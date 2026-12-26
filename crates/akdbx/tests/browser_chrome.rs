//! The page routes in a real Chrome: a temporary private profile on an X server of its own, with synthetic
//! pages from a loopback HTTPS server. It never uses a browser, a profile or a display that exists already.
//!
//! The host names go to the loopback server through Chrome's host resolver rules. Chrome keeps
//! `auth.example.com` in a process of its own, so frames in the tab's process and outside it both run.
#![cfg(target_os = "linux")]

use akdbx::browser_card::{self, BrowserCards, BrowserFields, FieldKind};
use akdbx::browser_code::BrowserCodes;
use akdbx::browser_identity::BrowserIdentities;
use akdbx::browser_password::cdp::{self, Cdp, Limits, PASSWORD_LIMITS};
use akdbx::browser_password::endpoint::{self, Connector, Endpoint, Profile};
use akdbx::browser_password::{BrowserPasswords, DELIVERY, FILL, Mode};
use akdbx::browser_slots::PinError;
use akdbx::card_processor::{self, FrameTarget, Held, PIN_SCRIPT, PinOptions};
use akdbx::clock::{self, Clock};
use akdbx::devtools_handoff::PassedDevTools;
use akdbx::field_targets::{FieldTargets, Fill, PinContext};
use akdbx::json::{Object, Value, json};
use akdbx::page_shape::{self, ShapeSource};
use akdbx::password_frames;
use akdbx::site_url::{Origin, canonical_origin};
use akdbx::target_error::{DeliveryError, TargetError};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    AtomEnum, ConnectionExt as _, CreateWindowAux, InputFocus, MapState, PropMode, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

/// A busy computer must not fail these tests, so a call may take longer than usual.
const LIMITS: Limits = Limits { timeout: Duration::from_secs(20), ..PASSWORD_LIMITS };

const HOSTS: [&str; 5] = [
    "login.example.com",
    "auth.example.com",
    "sso.example.com",
    "evil.example.net",
    // A listed payment processor. Its name goes to the loopback server too.
    "www.computop-paygate.com",
];
const FORM: &str = "<!doctype html><style>body{margin:0}input{display:block;width:200px;height:20px;margin:2px}\
</style><form><input id=username autocomplete=username><input id=password type=password \
autocomplete=current-password></form>";
const CARD: &str = "<!doctype html><style>body{margin:0}</style><input id=number autocomplete=cc-number>";
const HOSTED_URL: &str = "https://www.computop-paygate.com/payssl.aspx";
const CHECKOUT: &str = "<!doctype html><style>body{margin:0}input,select,button{display:block;width:200px;height:20px;\
margin:2px}</style><input id=number autocomplete=cc-number><input id=csc autocomplete=cc-csc><input id=plain>\
<select id=years autocomplete=cc-exp-year><option value=''></option><option value=2031>2031</option></select>\
<button type=button id=month aria-haspopup=listbox aria-controls=months aria-expanded=false>Month</button>\
<ul id=months role=listbox hidden><li role=option>08</li><li role=option>09</li></ul>\
<input id=tel autocomplete=tel><input id=mail autocomplete=email><input id=born type=date autocomplete=bday>\
<input id=otp><input id=short maxlength=4><input id=secret type=password><script>\
window.events = []; document.addEventListener('input', e => events.push(e.target.id));\
month.onclick = () => { months.hidden = !months.hidden; month.setAttribute('aria-expanded', !months.hidden); };\
months.onclick = e => { month.textContent = e.target.textContent; month.onclick(); };</script>";
/// Two boxes for digits of a phone number, and two that show the known ones. The focus moves on after each digit.
const DIGITS: &str = "<!doctype html><style>input{width:30px}</style><div><input maxlength=1 id=a><input maxlength=1 \
id=b><input maxlength=1 id=c disabled value=2><input maxlength=1 id=d disabled value=8></div>\
<script>a.oninput = () => b.focus()</script>";
const HOSTED: &str =
    "<!doctype html><style>body{margin:0}</style><input id=number autocomplete=off><input id=other>";
const NUMBER: &str = "4111111111111111";
const VALUE: &str = "SynthCapture-0123456789abcdef";
const OTHER: &str = "SynthOther-fedcba9876543210";
const KEY_URI: &str = "otpauth://totp/Synthetic:a?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic";
const USERNAME: &str = "frame.user+7@example.test";
const SECRET: &str = "Synthetic-ONLY!$`\\Aa19 Ω";
const NO_VALUES: &str = "Array.from(document.querySelectorAll('input')).every(e => !e.value)";

/// The page of a path: the same pages on every host.
fn page(path: &str) -> String {
    let frame = |url: &str, attributes: &str| {
        format!(
            "<iframe id=f src=\"{url}\" {attributes} style=\"width:280px;height:110px;border:0\"></iframe>"
        )
    };
    match path {
        "/form" => FORM.into(),
        "/card" => CARD.into(),
        "/inproc" => frame("https://sso.example.com/form", ""),
        "/same" => frame("https://login.example.com/form", ""),
        "/oopif" | "/hostile-top" => frame("https://auth.example.com/form", ""),
        "/nested" => frame("https://sso.example.com/mid", ""),
        "/mid" => {
            frame("https://auth.example.com/form", "").replace("280px", "260px").replace("110px", "90px")
        }
        "/hostile-child" => frame("https://evil.example.net/form", ""),
        "/hostile-middle" => frame("https://evil.example.net/mid", ""),
        "/sandbox-scripts-only" => {
            frame("https://sso.example.com/form", "sandbox='allow-scripts allow-forms'")
        }
        "/sandbox-no-scripts" => {
            frame("https://sso.example.com/form", "sandbox='allow-same-origin allow-forms'")
        }
        "/sandbox-allowed" => {
            frame("https://sso.example.com/form", "sandbox='allow-scripts allow-same-origin allow-forms'")
        }
        "/shop" => frame("https://evil.example.net/card", ""),
        "/checkout" => CHECKOUT.into(),
        "/digits" => DIGITS.into(),
        "/payssl.aspx" => HOSTED.into(),
        "/posted" => format!(
            "<form id=post method=post target=hosted action=\"{HOSTED_URL}\"></form><iframe id=f name=hosted \
             style=\"width:280px;height:110px;border:0\"></iframe><script>post.submit()</script>"
        ),
        "/shop-same-site" => frame("https://sso.example.com/card", ""),
        "/secret-frame" => frame("https://sso.example.com/secret", ""),
        "/secret-cross-site-frame" => frame("https://evil.example.net/secret", ""),
        "/code" => {
            format!("<!doctype html><style>body{{margin:0}}</style>{}", include_str!("data/setup_code.svg"))
        }
        "/secret" => format!(
            "<!doctype html><style>body{{margin:0}}code,input,span{{display:block;margin:2px;font:14px monospace}}\
             </style><p>Copy it now.</p><code id=secret tabindex=0>\n   {VALUE}\n</code>\
             <input id=tok readonly value=\"{VALUE}\"><input id=pw type=password value=\"{VALUE}\">\
             <code id=multi>{VALUE}<br>{OTHER}</code><code id=spaced>{VALUE} {OTHER}</code>\
             <code id=empty tabindex=0>   </code><code id=invisible style=\"visibility:hidden\">{VALUE}</code>\
             <code id=transparent style=\"opacity:0\">{VALUE}</code>\
             <code id=twin class=dup>{VALUE}</code><code class=dup>{OTHER}</code>\
             <code id=wrapper><span style=\"opacity:0\">{VALUE}</span></code><input id=writable value=\"{VALUE}\">\
             <div style=\"position:relative\"><code id=covered>{VALUE}</code>\
             <div style=\"position:absolute;inset:0;background:#fff\"></div></div>\
             <code id=clipped style=\"clip-path:inset(50%)\">{VALUE}</code>\
             <code id=indented style=\"overflow:hidden;text-indent:-9999px\">{VALUE}</code>\
             <code id=halfclip style=\"clip-path:inset(0 0 0 60%)\">{VALUE}</code>\
             <code id=clear style=\"color:transparent\">{VALUE}</code>\
             <code id=tiny style=\"font-size:0.5px\">{VALUE}</code>\
             <input id=masked readonly style=\"-webkit-text-security:disc\" value=\"{VALUE}\">"
        ),
        _ => "<!doctype html>blank".into(),
    }
}

/// Serve the pages over TLS until the test process ends. The threads own nothing but their sockets.
#[allow(deprecated)] // A loopback test server needs no post-quantum key exchange.
fn serve() -> u16 {
    let made = rcgen::generate_simple_self_signed(HOSTS.map(str::to_owned)).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || answer(socket, config));
        }
    });
    port
}

fn answer(socket: TcpStream, config: Arc<rustls::ServerConfig>) -> Option<()> {
    socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let stream = rustls::StreamOwned::new(rustls::ServerConnection::new(config).ok()?, socket);
    let mut stream = BufReader::new(stream);
    let mut first = String::new();
    stream.read_line(&mut first).ok()?;
    let mut line = String::new();
    while stream.read_line(&mut line).ok()? > 2 {
        line.clear();
    }
    let body = page(first.split(' ').nth(1)?.split('?').next()?);
    let stream = stream.get_mut();
    let head =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: ";
    write!(stream, "{head}{}\r\n\r\n{body}", body.len()).ok()?;
    stream.conn.send_close_notify();
    stream.flush().ok()
}

/// Something that runs just before the page gets one named function.
type Race = Arc<Mutex<Option<(&'static str, Box<dyn FnOnce() + Send>)>>>;

struct Racing {
    inner: Box<dyn Cdp>,
    race: Race,
}

impl Cdp for Racing {
    fn timeout(&self) -> Duration {
        self.inner.timeout()
    }

    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> cdp::Result<Object> {
        let race = self.race.lock().take_if(|(function, _)| params["functionDeclaration"] == *function);
        if let Some((_, act)) = race {
            act();
        }
        self.inner.call_within(method, params, session, timeout)
    }
}

/// A second connection that looks at the page and changes it.
struct Observer {
    browser: Mutex<Box<dyn Cdp>>,
    page: String,
    session: String,
    /// The session of each frame target, by target ID.
    sessions: Mutex<HashMap<String, String>>,
}

impl Observer {
    fn call(&self, method: &str, params: Value, session: Option<&str>) -> cdp::Result<Object> {
        self.browser.lock().call(method, params, session)
    }

    fn evaluate(&self, mut params: Value, session: &str) -> cdp::Result<Value> {
        params["returnByValue"] = json!(true);
        params["userGesture"] = json!(true);
        let result = self.call("Runtime.evaluate", params, Some(session))?;
        if result.contains_key("exceptionDetails") {
            return Err(TargetError::Unavailable);
        }
        Ok(cdp::value(&result).cloned().unwrap_or_default())
    }

    fn top(&self, expression: &str) -> Value {
        self.evaluate(json!({ "expression": expression }), &self.session).expect(expression)
    }

    /// The ID, URL and session of each frame of the tab.
    fn frames(&self) -> cdp::Result<Vec<(String, String, String)>> {
        let mut sessions = vec![self.session.clone()];
        // The loop below takes the lock again.
        let targets = cdp::targets(&mut **self.browser.lock())?;
        for target in targets {
            if target["type"] == "iframe" {
                let id = cdp::text(&target, "targetId")?;
                let known = self.sessions.lock().get(id).cloned();
                let session = match known {
                    Some(session) => session,
                    None => cdp::attach(&mut **self.browser.lock(), id)?,
                };
                self.sessions.lock().insert(id.to_owned(), session.clone());
                sessions.push(session);
            }
        }
        let mut found = Vec::new();
        for session in sessions {
            let mut pending = vec![Value::Object(cdp::frame_tree(&mut **self.browser.lock(), &session)?)];
            while let Some(mut node) = pending.pop() {
                let frame = node["frame"].as_object().unwrap();
                found.push((
                    cdp::text(frame, "id")?.to_owned(),
                    password_frames::document_url(frame)?,
                    session.clone(),
                ));
                if let Some(Value::Array(children)) = node.get_mut("childFrames").map(Value::take) {
                    pending.extend(children);
                }
            }
        }
        Ok(found)
    }

    fn try_frame(&self, id: &str, expression: &str) -> cdp::Result<Value> {
        let frames = self.frames()?;
        let (_, _, session) = frames.iter().find(|frame| frame.0 == id).ok_or(TargetError::Unavailable)?;
        let world = cdp::isolated_world(&mut **self.browser.lock(), id, "observer", session)?;
        self.evaluate(json!({"expression": expression, "contextId": world}), session)
    }

    fn frame(&self, id: &str, expression: &str) -> Value {
        self.try_frame(id, expression).expect(expression)
    }

    /// True when a field of some document has the secret. A document that went away has no field.
    fn secret_anywhere(&self) -> bool {
        let look = format!(
            "Array.from(document.querySelectorAll('input')).some(e => e.value === {})",
            json!(SECRET)
        );
        self.frames()
            .unwrap()
            .iter()
            .any(|(id, _, _)| self.try_frame(id, &look).is_ok_and(|found| found == true))
    }
}

fn wait<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(Instant::now() < end, "{what} did not happen in time");
        sleep(Duration::from_millis(20));
    }
}

/// A child process of this test, ended with it.
struct Owned(Child);

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Lab {
    passwords: BrowserPasswords,
    cards: BrowserCards,
    identities: BrowserIdentities,
    codes: BrowserCodes,
    race: Race,
    observer: Arc<Observer>,
    profile: PathBuf,
    display: RustConnection,
    window: u32,
    other_window: u32,
    // Fields drop in this order: Chrome, its display, its folder.
    chrome: Owned,
    _server: Owned,
    _folder: tempfile::TempDir,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.observer.call("Browser.close", json!({}), None);
        let end = Instant::now() + Duration::from_secs(8);
        while matches!(self.chrome.0.try_wait(), Ok(None)) && Instant::now() < end {
            sleep(Duration::from_millis(20));
        }
        if matches!(self.chrome.0.try_wait(), Ok(None)) {
            // The process group of this test's own Chrome.
            if let Some(group) = rustix::process::Pid::from_raw(self.chrome.0.id() as i32) {
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            }
        }
    }
}

fn program(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let folders: Vec<PathBuf> = std::env::split_paths(&path).collect();
    names
        .iter()
        .flat_map(|name| folders.iter().map(move |folder| folder.join(name)))
        .find(|file| file.is_file())
}

fn start_display() -> (Owned, String) {
    let mut server = Owned(
        Command::new("Xvfb")
            .args(["-displayfd", "1", "-screen", "0", "640x480x24", "-nolisten", "tcp"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut number = Vec::new();
    let mut output = server.0.stdout.take().unwrap();
    let mut byte = [0];
    while output.read(&mut byte).unwrap() == 1 && byte != *b"\n" {
        number.push(byte[0]);
    }
    (server, format!(":{}", String::from_utf8(number).unwrap()))
}

impl Lab {
    /// `None` when Chrome or Xvfb is not installed.
    fn start() -> Option<Lab> {
        let binary = program(&["google-chrome", "chromium"])?;
        program(&["Xvfb"])?;
        let folder =
            tempfile::Builder::new().permissions(PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let profile = folder.path().canonicalize().unwrap().join("profile");
        std::fs::create_dir(&profile).unwrap();
        std::fs::set_permissions(&profile, PermissionsExt::from_mode(0o700)).unwrap();
        let (server, display_name) = start_display();
        let port = serve();
        let rules: Vec<String> = HOSTS.iter().map(|host| format!("MAP {host} 127.0.0.1:{port}")).collect();
        let chrome = Command::new("sh")
            .args(["-c", "umask 077; exec \"$@\"", "sh"])
            .arg(binary)
            .arg(format!("--user-data-dir={}", profile.display()))
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--disable-extensions",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--remote-debugging-port=0",
                "--site-per-process",
                "--isolate-origins=https://auth.example.com",
                "--no-proxy-server",
                "--ignore-certificate-errors",
                "--window-position=0,0",
                "--window-size=620,460",
                "--ozone-platform=x11",
            ])
            .arg(format!("--host-resolver-rules={}", rules.join(",")))
            .arg("https://login.example.com/blank")
            .env("DISPLAY", &display_name)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/akdbx-page-test")
            .env("NO_AT_BRIDGE", "1")
            .env_remove("AT_SPI_BUS_ADDRESS")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XAUTHORITY")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut chrome = Owned(chrome);
        let source = Profile::Folder(profile.clone());
        let mut browser = wait("the debugging connection", || {
            assert!(chrome.0.try_wait().unwrap().is_none(), "Chrome ended");
            endpoint::open(&source, endpoint::endpoint, LIMITS).ok()
        });
        let page = wait("the first page", || {
            let targets = cdp::targets(&mut *browser).ok()?;
            let page = targets.iter().find(|target| target["type"] == "page")?;
            Some(cdp::text(page, "targetId").unwrap().to_owned())
        });
        let session = cdp::attach(&mut *browser, &page).unwrap();
        let observer =
            Arc::new(Observer { browser: Mutex::new(browser), page, session, sessions: Mutex::default() });
        let (display, _) = x11rb::connect(Some(&display_name)).unwrap();
        let window = wait("the browser window", || browser_window(&display, chrome.0.id()));
        let screen = &display.setup().roots[0];
        let other_window = display.generate_id().unwrap();
        let options = CreateWindowAux::new().override_redirect(1);
        display
            .create_window(
                0,
                other_window,
                screen.root,
                630,
                470,
                5,
                5,
                0,
                WindowClass::INPUT_OUTPUT,
                0,
                &options,
            )
            .unwrap();
        display.map_window(other_window).unwrap();
        display.sync().unwrap();
        let race = Race::default();
        let connector = |read: fn(&Path, &[u32]) -> cdp::Result<Endpoint>| -> Connector {
            let race = race.clone();
            Box::new(move |profile| {
                let inner = endpoint::open(profile, read, LIMITS)?;
                Ok(Box::new(Racing { inner, race: race.clone() }))
            })
        };
        let (clock, checkout) = (Clock::monotonic, || connector(browser_card::browser_endpoint));
        let profile_of = || Some(source.clone());
        let passwords =
            BrowserPasswords::with_connector(profile_of(), None, clock(), connector(endpoint::endpoint));
        let cards = BrowserCards::with_connector(profile_of(), None, clock(), checkout());
        let identities = BrowserIdentities::with_connector(profile_of(), None, clock(), checkout());
        let codes = BrowserCodes::with_connector(profile_of(), None, clock(), checkout());
        Some(Lab {
            passwords,
            cards,
            identities,
            codes,
            race,
            observer,
            profile,
            display,
            window,
            other_window,
            chrome,
            _server: server,
            _folder: folder,
        })
    }

    fn activate(&self, window: u32) {
        let root = self.display.setup().roots[0].root;
        let atom = self.display.intern_atom(false, b"_NET_ACTIVE_WINDOW").unwrap().reply().unwrap().atom;
        self.display.change_property32(PropMode::REPLACE, root, atom, AtomEnum::WINDOW, &[window]).unwrap();
        self.display.set_input_focus(InputFocus::PARENT, window, x11rb::CURRENT_TIME).unwrap();
        self.display.sync().unwrap();
    }

    /// Load a page, and return the ID of the frame whose document is `inner`.
    fn open(&self, url: &str, inner: &str) -> String {
        // The mark goes away with the old document, also when both have one URL. A new fragment alone would not
        // load a new document, so such a page comes after another one.
        let blank = "https://login.example.com/blank";
        for url in [blank, url].into_iter().skip(usize::from(!url.contains('#'))) {
            self.observer.top("window.old = true; null");
            self.observer.call("Page.navigate", json!({ "url": url }), Some(&self.observer.session)).unwrap();
            wait("a page load", || {
                let state =
                    json!({"expression": "window.old ? '' : location.href + ' ' + document.readyState"});
                let state = self.observer.evaluate(state, &self.observer.session).ok()?;
                (state == format!("{url} complete")).then_some(())
            });
        }
        wait("a frame load", || {
            let frames = self.observer.frames().ok()?;
            let (id, _, _) = frames.iter().find(|frame| frame.1 == inner)?;
            let done = self.observer.try_frame(id, "document.readyState === 'complete'").ok()?;
            (done == true).then(|| id.clone())
        })
    }

    fn focus(&self, frame: &str, selector: &str) {
        self.activate(self.window);
        let field = format!("document.querySelector({})", json!(selector));
        self.observer.frame(
            frame,
            &format!("(e => {{ window.focus(); if (e.tabIndex < 0) e.tabIndex = -1; e.focus(); }})({field})"),
        );
        let focused = format!("document.hasFocus() && document.activeElement === {field}");
        wait("the focus", || (self.observer.frame(frame, &focused) == true).then_some(()));
        // The process of the top document can learn it a little later than the process of the frame.
        wait("the focus of the page", || (self.observer.top("document.hasFocus()") == true).then_some(()));
    }

    /// Give the page the focus, but none of its fields.
    fn focus_page(&self) {
        self.activate(self.window);
        wait("the focus", || {
            (self.observer.top("window.focus(), document.hasFocus()") == true).then_some(())
        });
    }

    fn unfocus(&self) {
        self.activate(self.other_window);
        wait("the loss of the focus", || (self.observer.top("!document.hasFocus()") == true).then_some(()));
    }

    fn pin(&self, request: &Object) -> Result<Value, PinError> {
        self.passwords.pin(request, None)
    }

    fn fill_until(
        &self,
        pinned: &Value,
        mode: Mode,
        origin: &str,
        deadline: f64,
    ) -> Result<(), DeliveryError> {
        let mut pin = self
            .passwords
            .consume(pinned["target"].as_str().unwrap())
            .map_err(|_| DeliveryError { started: false })?;
        let (username, password) = if mode == Mode::Totp { ("", "050471") } else { (USERNAME, SECRET) };
        self.passwords.deliver(&mut pin, mode, username, password, &origins(origin), &|| true, deadline)
    }

    fn fill(&self, pinned: &Value, mode: Mode, origin: &str) -> Result<(), DeliveryError> {
        self.fill_until(pinned, mode, origin, clock::monotonic() + 30.0)
    }

    /// Fill a code into a page of the login host.
    fn fill_code(&self, pinned: &Value, code: &str) -> Result<(), DeliveryError> {
        let mut pin = self
            .passwords
            .consume(pinned["target"].as_str().unwrap())
            .map_err(|_| DeliveryError { started: false })?;
        let deadline = clock::monotonic() + 30.0;
        self.passwords.deliver(&mut pin, Mode::Totp, "", code, &origins(LOGIN), &|| true, deadline)
    }

    fn read(&self, pinned: &Value, origin: &str) -> cdp::Result<String> {
        let mut pin = self.passwords.consume(pinned["target"].as_str().unwrap())?;
        let value = self.passwords.read(&mut pin, &origins(origin), &|| true, clock::monotonic() + 30.0)?;
        Ok(value.to_string())
    }

    /// Run `act` just before the page gets `function`.
    fn before(&self, function: &'static str, act: impl FnOnce(&Observer) + Send + 'static) {
        let observer = self.observer.clone();
        *self.race.lock() = Some((function, Box::new(move || act(&observer))));
    }

    fn values(&self, frame: &str) -> Value {
        self.observer.frame(frame, "[username.value, password.value]")
    }

    fn request(&self, top_url: &str, frame: &str, mode: Mode, origin: Option<&str>) -> Object {
        let mut request = json!({"action": "pin-password-target", "password_protocol": 1,
                                 "page_id": self.observer.page, "frame_id": frame, "top_url": top_url,
                                 "selector": if mode == Mode::Username { "#username" } else { "#password" },
                                 "mode": mode.name()});
        if mode == Mode::Login {
            request["username_selector"] = json!("#username");
        }
        if mode == Mode::Read {
            request["capture_protocol"] = json!(1);
        }
        if let Some(origin) = origin {
            request["frame_protocol"] = json!(1);
            request["frame_origin"] = json!(origin);
        }
        object(request)
    }

    fn listing(&self, top_url: &str) -> Value {
        let request = json!({"action": "list-password-frames", "password_protocol": 1, "frame_protocol": 1,
                             "top_url": top_url});
        self.passwords.frames(&object(request), None).unwrap()
    }
}

/// The window of a process, once it shows.
fn browser_window(display: &RustConnection, process: u32) -> Option<u32> {
    let atom = display.intern_atom(false, b"_NET_WM_PID").ok()?.reply().ok()?.atom;
    let root = display.setup().roots[0].root;
    display.query_tree(root).ok()?.reply().ok()?.children.into_iter().find(|&window| {
        let look = || {
            let owner =
                display.get_property(false, window, atom, AtomEnum::CARDINAL, 0, 1).ok()?.reply().ok()?;
            let class = display
                .get_property(false, window, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 1)
                .ok()?
                .reply()
                .ok()?;
            let shown = display.get_window_attributes(window).ok()?.reply().ok()?.map_state;
            Some(
                owner.value32()?.next() == Some(process)
                    && class.value_len > 0
                    && shown == MapState::VIEWABLE,
            )
        };
        // A window of the start can go away during the look.
        look() == Some(true)
    })
}

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn with(request: &Object, changes: Value) -> Object {
    let mut request = request.clone();
    request.extend(object(changes));
    request
}

fn origins(origin: &str) -> Vec<Origin> {
    vec![canonical_origin(origin).unwrap()]
}

fn refused(reason: &'static str) -> Result<Value, PinError> {
    Err(PinError::Target(TargetError::Refused(reason)))
}

const LOGIN: &str = "https://login.example.com";
const FORM_URL: &str = "https://login.example.com/form";

/// The main document's form with a pin on its password field.
fn pinned_form(lab: &Lab) -> (String, Value) {
    let frame = lab.open(FORM_URL, FORM_URL);
    lab.focus(&frame, "#password");
    let pinned = lab.pin(&lab.request(FORM_URL, &frame, Mode::Password, None)).unwrap();
    (frame, pinned)
}

fn main_document_fills(lab: &Lab) {
    for (mode, suffix) in [
        (Mode::Password, ""),
        (Mode::Username, ""),
        (Mode::Login, ""),
        (Mode::Password, "#account%2Fpassword"),
        (Mode::Password, "?step=password#signin"),
        (Mode::Password, "#"),
        (Mode::Login, "#signin"),
    ] {
        let url = format!("{FORM_URL}{suffix}");
        let frame = lab.open(&url, &url);
        let field = if mode == Mode::Password { "#password" } else { "#username" };
        lab.focus(&frame, field);
        let pinned = lab
            .pin(&lab.request(&url, &frame, mode, None))
            .unwrap_or_else(|error| panic!("{mode:?} {suffix}: {error}"));
        assert_eq!((&pinned["expires_in"], &pinned["target_delivery"]), (&json!(30), &json!(DELIVERY)));
        assert_eq!(lab.fill(&pinned, mode, LOGIN), Ok(()), "{mode:?} {suffix}");
        let username = if mode == Mode::Password { "" } else { USERNAME };
        let password = if mode == Mode::Username { "" } else { SECRET };
        assert_eq!(lab.values(&frame), json!([username, password]));
        // The fill moves no focus, and a pin works once.
        assert_eq!(lab.observer.top("'#' + document.activeElement.id"), field);
        assert_eq!(lab.fill(&pinned, mode, LOGIN), Err(DeliveryError { started: false }));
    }
}

fn wrong_requests_refuse(lab: &Lab) {
    let url = format!("{FORM_URL}#account%2Fpassword");
    let frame = lab.open(&url, &url);
    lab.focus(&frame, "#password");
    let good = lab.request(&url, &frame, Mode::Password, None);
    for wrong in [FORM_URL.to_owned(), url.replace("%2F", "/"), format!("{url}-other")] {
        assert_eq!(lab.pin(&with(&good, json!({ "top_url": wrong }))), refused("page-changed"));
    }
    for (changes, reason) in [
        (json!({"frame_id": "wrong"}), "frame-changed"),
        (json!({"selector": "#missing"}), "selector-none"),
        (json!({"selector": "input"}), "selector-many"),
        (json!({"selector": "#username"}), "field-kind"),
    ] {
        assert_eq!(lab.pin(&with(&good, changes)), refused(reason));
    }
    assert_eq!(
        lab.pin(&with(&good, json!({"password_protocol": true}))),
        Err(PinError::Target(TargetError::Unavailable))
    );
    // A login of another origin, or another mode, never fills.
    let pinned = lab.pin(&good).unwrap();
    assert_eq!(
        lab.fill(&pinned, Mode::Password, "https://auth.example.com"),
        Err(DeliveryError { started: false })
    );
    let pinned = lab.pin(&good).unwrap();
    assert_eq!(lab.fill(&pinned, Mode::Login, LOGIN), Err(DeliveryError { started: false }));
    assert_eq!(lab.values(&frame), json!(["", ""]));
}

fn changes_after_the_pin_refuse(lab: &Lab) {
    for change in [
        "username.focus()",
        "password.type='text'",
        "password.autocomplete='cc-csc'",
        "password.autocomplete='off'",
        "password.disabled=true",
        "password.readOnly=true",
        "password.style.display='none'",
        "password.setAttribute('inert','')",
        "password.outerHTML='<input id=password type=password>'",
        "document.body.insertAdjacentHTML('beforeend','<input id=password type=password>')",
        "history.pushState(null,'','/other')",
        "history.pushState(null,'','/other');history.replaceState(null,'','/form')",
        "{const old=password;old.remove();document.body.append(old);old.focus()}",
        // The focus came back, but the pin does not.
        "username.focus();password.focus()",
        "location.hash='other'",
        "location.reload()",
    ] {
        let (_, pinned) = pinned_form(lab);
        lab.observer.top(change);
        assert!(lab.fill(&pinned, Mode::Password, LOGIN).is_err(), "{change}");
        assert!(!lab.observer.secret_anywhere(), "{change}");
    }
    let (_, pinned) = pinned_form(lab);
    lab.unfocus();
    assert!(lab.fill(&pinned, Mode::Password, LOGIN).is_err());
    assert_eq!(lab.observer.top(NO_VALUES), true);
}

fn a_change_just_before_the_write_refuses(lab: &Lab) {
    for change in [
        "username.focus()",
        "password.outerHTML='<input id=password type=password>'",
        "location.hash='other'",
        "location.hash='other';history.replaceState(null,'','/form')",
    ] {
        let (_, pinned) = pinned_form(lab);
        lab.before(FILL, move |page| drop(page.top(change)));
        assert!(lab.fill(&pinned, Mode::Password, LOGIN).is_err(), "{change}");
        assert!(lab.race.lock().is_none(), "the race did not run");
        assert!(!lab.observer.secret_anywhere(), "{change}");
    }
    // A busy page runs the queued fill only after its deadline.
    let (_, pinned) = pinned_form(lab);
    lab.before(FILL, |page| {
        page.top("setTimeout(()=>{const end=performance.now()+900;while(performance.now()<end){}},0)");
    });
    assert!(lab.fill_until(&pinned, Mode::Password, LOGIN, clock::monotonic() + 0.6).is_err());
    assert!(lab.race.lock().is_none(), "the race did not run");
    assert_eq!(lab.observer.top(NO_VALUES), true);
}

fn a_login_writes_both_fields_before_any_page_handler(lab: &Lab) {
    let frame = lab.open(FORM_URL, FORM_URL);
    lab.focus(&frame, "#username");
    lab.observer.top("username.addEventListener('input',()=>{window.seen=password.value;username.focus()})");
    let pinned = lab.pin(&lab.request(FORM_URL, &frame, Mode::Login, None)).unwrap();
    assert_eq!(lab.fill(&pinned, Mode::Login, LOGIN), Ok(()));
    assert_eq!(lab.observer.top("window.seen"), SECRET);
}

fn a_page_without_the_focus_has_one_reason(lab: &Lab) {
    let frame = lab.open(FORM_URL, FORM_URL);
    let requests = [Mode::Password, Mode::Username, Mode::Login, Mode::Totp, Mode::Read];
    let requests = requests.map(|mode| lab.request(FORM_URL, &frame, mode, None));
    let refuse = |lab: &Lab| {
        for request in &requests {
            for selector in ["#password", "#missing", "input"] {
                let answer = lab.pin(&with(request, json!({ "selector": selector })));
                assert_eq!(answer, Err(PinError::Target(TargetError::PAGE_FOCUS)));
            }
        }
    };
    lab.focus(&frame, "#password");
    lab.unfocus();
    refuse(lab);
    lab.focus(&frame, "#password");
    let tab = lab.observer.call("Target.createTarget", json!({"url": "about:blank"}), None).unwrap();
    lab.observer.call("Target.activateTarget", json!({"targetId": tab["targetId"]}), None).unwrap();
    wait("a hidden page", || {
        (lab.observer.top("document.visibilityState === 'hidden' && !document.hasFocus()") == true)
            .then_some(())
    });
    refuse(lab);
    lab.observer.call("Target.closeTarget", json!({"targetId": tab["targetId"]}), None).unwrap();
    lab.observer.call("Target.activateTarget", json!({"targetId": lab.observer.page}), None).unwrap();
    // With the focus back, the check of the field answers.
    lab.focus(&frame, "#password");
    assert_eq!(lab.pin(&with(&requests[0], json!({"selector": "#missing"}))), refused("selector-none"));
    lab.observer.top("password.setAttribute('autocomplete', 'off'); password.disabled = true");
    // Chrome takes the focus from a disabled field at its next update.
    wait("the lost focus", || {
        (lab.observer.top("document.activeElement !== password") == true).then_some(())
    });
    let found = lab.pin(&with(&requests[0], json!({"explain": true}))).unwrap();
    assert_eq!(found, akdbx::reasons::explained(["token-off", "field-disabled", "field-focus"]));
}

fn codes_fill_only_as_a_whole(lab: &Lab) {
    let form = "https://sso.example.com/form";
    for (top, origin) in [(form, None), ("https://login.example.com/inproc", Some("https://sso.example.com"))]
    {
        let frame = lab.open(top, form);
        let change = "password.id='otp';otp.type='text';otp.autocomplete='one-time-code'";
        lab.observer.frame(&frame, change);
        lab.focus(&frame, "#otp");
        let request = with(&lab.request(top, &frame, Mode::Totp, origin), json!({"selector": "#otp"}));
        let pinned = lab.pin(&request).unwrap();
        assert_eq!(lab.fill(&pinned, Mode::Totp, "https://sso.example.com"), Ok(()));
        assert_eq!(lab.observer.frame(&frame, "[otp.value, username.value]"), json!(["050471", ""]));
        // A field for one digit that is not the first box of a split code never gets the code.
        lab.observer.frame(&frame, "otp.value=''; otp.maxLength=1");
        assert_eq!(lab.pin(&request), refused("field-kind"));
        assert_eq!(lab.observer.frame(&frame, "otp.value"), "");
        // Neither does a field that becomes one after the pin.
        lab.observer.frame(&frame, "otp.removeAttribute('maxlength')");
        let pinned = lab.pin(&request).unwrap();
        lab.observer.frame(&frame, "otp.maxLength=1");
        assert_eq!(
            lab.fill(&pinned, Mode::Totp, "https://sso.example.com"),
            Err(DeliveryError { started: false })
        );
        assert_eq!(lab.observer.frame(&frame, "otp.value"), "");
    }
}

/// Boxes for one digit each, on a page that keeps the code in its own state: each edit builds the next code from the
/// last drawn one, draws every box from it and moves the focus to the next box.
const SPLIT_PAGE: &str = r#"(({boxes, attributes, halves, style, extra}) => {
  const row = Array.from({length: boxes}, (_, i) =>
    `<div><input id="b${i}" maxlength=1 ${attributes} ${(extra || {})[i] || ''}></div>`);
  const half = inputs => '<div style="display:flex">' + inputs.join('') + '</div>';
  document.body.innerHTML = '<input id="key" disabled value="unrelated"><div id="group" style="display:flex;gap:4px;' +
    (style || '') + '">' + (halves ? half(row.slice(0, boxes / 2)) + '<b>-</b>' + half(row.slice(boxes / 2)) : row.join('')) +
    '</div>';
  const all = [...document.querySelectorAll('#group input')];
  window.splitBoxes = all; window.keyEvents = 0; window.completed = []; window.edits = 0; window.closeAfter = null;
  document.onkeydown = () => keyEvents++;
  let code = Array(boxes).fill('');
  all.forEach((e, i) => {
    e.style.width = '20px';
    e.addEventListener('input', () => {
      edits++;
      code = code.map((d, n) => n === i ? e.value : d);
      all.forEach((other, n) => { other.value = code[n]; });
      if (closeAfter === i) all.forEach(other => { other.disabled = true; });
      if (code.join('').length === boxes) { completed.push(code.join('')); all.forEach(other => { other.disabled = true; }); }
      else if (i + 1 < boxes) all[i + 1].focus();
    });
  });
})"#;
const BLANK_URL: &str = "https://login.example.com/blank";
const NO_DIGIT: &str = "splitBoxes.every(e => e.value === '') && edits === 0 && keyEvents === 0";

/// Draw the boxes, focus one of them and give the request that pins it.
fn split_page(lab: &Lab, selector: &str, changes: Value) -> Object {
    let frame = lab.open(BLANK_URL, BLANK_URL);
    let mut options = json!({"boxes": 6, "attributes":
                             "type=text inputmode=numeric pattern=\"[0-9]*\" placeholder=0"});
    options.as_object_mut().unwrap().extend(object(changes));
    lab.observer.top(&format!("{SPLIT_PAGE}({options})"));
    lab.activate(lab.window);
    lab.observer.top(&format!("window.focus(); document.querySelector('{selector}').focus()"));
    wait("the focus of the page", || (lab.observer.top("document.hasFocus()") == true).then_some(()));
    with(&lab.request(BLANK_URL, &frame, Mode::Totp, None), json!({"selector": selector}))
}

fn a_split_code_fills_one_digit_into_each_box(lab: &Lab) {
    for (options, code) in [
        (json!({}), "050471"),
        (json!({"halves": true}), "050471"),
        (json!({"attributes": "type=tel autocomplete=one-time-code"}), "050471"),
        (json!({"attributes": "type=password aria-label=\"OTP digit\""}), "050471"),
        (json!({"attributes": r#"type=text pattern="\d{1}" autocomplete=off"#}), "050471"),
        (json!({"boxes": 8}), "07081804"),
        (json!({"boxes": 8, "halves": true}), "07081804"),
    ] {
        let request = split_page(lab, "#b0", options.clone());
        let pinned = lab.pin(&request).unwrap_or_else(|error| panic!("{options}: {error}"));
        assert_eq!(lab.fill_code(&pinned, code), Ok(()), "{options}");
        let found = lab.observer.top("[completed, edits, keyEvents, key.value]");
        assert_eq!(found, json!([[code], code.len(), 0, "unrelated"]), "{options}");
        assert_eq!(lab.fill_code(&pinned, code), Err(DeliveryError { started: false }));
    }
}

fn other_groups_of_boxes_get_no_digit(lab: &Lab) {
    let extra = |number: &str, attributes: &str| json!({"extra": {number: attributes}});
    for (selector, options) in [
        // Not the first box.
        ("#b1", json!({})),
        ("#b0", json!({"boxes": 4})),
        ("#b0", json!({"boxes": 5})),
        ("#b0", json!({"boxes": 7})),
        ("#b0", json!({"boxes": 9})),
        // Eight boxes and a code of six digits.
        ("#b0", json!({"boxes": 8})),
        // Boxes that also take the letters of a recovery code.
        ("#b0", json!({"attributes": "type=text pattern=\"[A-Za-z0-9]*\""})),
        ("#b0", json!({"attributes": "type=text pattern=\"[0-9]{6}\""})),
        ("#b0", json!({"attributes": "type=text autocomplete=cc-number"})),
        ("#b0", extra("3", "aria-label=\"Card number\"")),
        ("#b0", extra("3", "style=\"opacity:0\"")),
        ("#b0", extra("3", "disabled")),
        ("#b0", extra("3", "readonly")),
        ("#b0", json!({"attributes": "", "extra": {"5": "type=hidden"}})),
        ("#b0", json!({"style": "flex-direction:row-reverse"})),
        ("#b0", json!({"style": "flex-direction:column"})),
    ] {
        let request = split_page(lab, selector, options.clone());
        if let Ok(pinned) = lab.pin(&request) {
            assert_eq!(lab.fill_code(&pinned, "050471"), Err(DeliveryError { started: false }), "{options}");
        }
        assert_eq!(lab.observer.top(NO_DIGIT), true, "{options}");
    }
}

fn a_changed_box_ends_the_pin_of_a_split_code(lab: &Lab) {
    for change in [
        "b3.remove()",
        "b3.outerHTML='<input id=b3 maxlength=1>'",
        "b3.maxLength=2;b3.maxLength=1",
        "b3.disabled=true",
        "b3.style.display='none'",
        "b3.setAttribute('aria-label','Card number')",
        "b1.focus()",
        "group.insertAdjacentHTML('beforeend','<input maxlength=1>')",
        "group.style.flexDirection='row-reverse'",
    ] {
        let pinned = lab.pin(&split_page(lab, "#b0", json!({}))).unwrap();
        lab.observer.top(&format!("{change}; null"));
        assert_eq!(lab.fill_code(&pinned, "050471"), Err(DeliveryError { started: false }), "{change}");
        assert_eq!(lab.observer.top(NO_DIGIT), true, "{change}");
    }
}

fn a_page_that_stops_a_split_code_gets_no_more_digits(lab: &Lab) {
    for stop in [
        "closeAfter = 2",
        "b2.addEventListener('input', () => b3.remove())",
        "b2.addEventListener('input', () => history.pushState(null, '', '/other'))",
    ] {
        let request = split_page(lab, "#b0", json!({}));
        lab.observer.top(&format!("{stop}; null"));
        let pinned = lab.pin(&request).unwrap();
        assert_eq!(lab.fill_code(&pinned, "050471"), Err(DeliveryError { started: true }), "{stop}");
        let left = "edits === 3 && completed.length === 0 && splitBoxes.slice(3).every(e => e.value === '')";
        assert_eq!(lab.observer.top(left), true, "{stop}");
    }
}

fn child_frames_fill_only_their_own_fields(lab: &Lab) {
    for (path, origin, own_process) in [
        ("/same", LOGIN, Some(false)),
        ("/inproc", "https://sso.example.com", Some(false)),
        ("/oopif", "https://auth.example.com", Some(true)),
        ("/nested", "https://auth.example.com", Some(true)),
        ("/sandbox-allowed", "https://sso.example.com", None),
    ] {
        for mode in [Mode::Password, Mode::Login, Mode::Username] {
            let top = format!("{LOGIN}{path}");
            let frame = lab.open(&top, &format!("{origin}/form"));
            let listed = lab.listing(&top);
            assert_eq!(listed["page_id"], json!(lab.observer.page));
            assert!(!listed.to_string().contains("/form"));
            let mine = listed["frames"].as_array().unwrap().iter().find(|entry| entry["frame_id"] == *frame);
            let mine = mine.unwrap();
            assert_eq!((&mine["eligible"], &mine["origin"]), (&json!(true), &json!(origin)), "{path}");
            assert_eq!(mine["visible_fields"], json!({"password": 1, "text": 1}));
            assert!(own_process.is_none_or(|own| mine["out_of_process"] == own), "{path}");
            lab.focus(&frame, if mode == Mode::Password { "#password" } else { "#username" });
            let request = lab.request(&top, &frame, mode, Some(origin));
            let pinned = lab.pin(&request).unwrap();
            assert_eq!(lab.fill(&pinned, mode, origin), Ok(()), "{path} {mode:?}");
            let username = if mode == Mode::Password { "" } else { USERNAME };
            let password = if mode == Mode::Username { "" } else { SECRET };
            assert_eq!(lab.values(&frame), json!([username, password]));
            assert_eq!(lab.observer.top(NO_VALUES), true);
        }
    }
}

fn hostile_and_sandboxed_routes_refuse(lab: &Lab) {
    for (top, origin, reason) in [
        ("https://login.example.com/hostile-child", "https://evil.example.net", "frame-cross-site"),
        ("https://login.example.com/hostile-middle", "https://auth.example.com", "frame-cross-site"),
        ("https://evil.example.net/hostile-top", "https://auth.example.com", "frame-cross-site"),
        ("https://login.example.com/sandbox-no-scripts", "https://sso.example.com", "frame-owner"),
        ("https://login.example.com/sandbox-scripts-only", "https://sso.example.com", "frame-owner"),
    ] {
        let frame = lab.open(top, &format!("{origin}/form"));
        let listed = lab.listing(top);
        let mine = listed["frames"].as_array().unwrap().iter().find(|entry| entry["frame_id"] == *frame);
        assert_eq!(mine.unwrap()["eligible"], false, "{top}");
        if !top.contains("no-scripts") {
            lab.focus(&frame, "#password");
        } else {
            lab.focus_page();
        }
        assert_eq!(
            lab.pin(&lab.request(top, &frame, Mode::Password, Some(origin))),
            refused(reason),
            "{top}"
        );
        assert_eq!(lab.values(&frame), json!(["", ""]));
    }
}

fn a_wrong_route_refuses(lab: &Lab) {
    let (top, origin) = ("https://login.example.com/oopif", "https://auth.example.com");
    let frame = lab.open(top, "https://auth.example.com/form");
    lab.focus(&frame, "#password");
    let good = lab.request(top, &frame, Mode::Password, Some(origin));
    let main = lab.listing(top)["main_frame_id"].clone();
    for changes in [
        json!({"frame_origin": "https://sso.example.com"}),
        json!({"frame_origin": "https://auth.example.com/"}),
        json!({"frame_origin": "https://AUTH.example.com"}),
        json!({"frame_origin": "http://auth.example.com"}),
        json!({"frame_origin": "https://auth.example.com:443"}),
        json!({"frame_id": main}),
        json!({"frame_id": "0".repeat(32)}),
        json!({"top_url": format!("{top}#x")}),
        json!({"frame_protocol": 2}),
        json!({"frame_protocol": true}),
    ] {
        assert!(lab.pin(&with(&good, changes.clone())).is_err(), "{changes}");
    }
    // The route of the main document never reaches a child.
    assert_eq!(lab.pin(&lab.request(top, &frame, Mode::Password, None)), refused("frame-changed"));
    let pinned = lab.pin(&good).unwrap();
    assert!(lab.fill(&pinned, Mode::Password, LOGIN).is_err());
    assert_eq!(lab.values(&frame), json!(["", ""]));
    // A frame that is gone. It had no focus, so the page keeps its own.
    let (top, origin) = ("https://login.example.com/inproc", "https://sso.example.com");
    let frame = lab.open(top, "https://sso.example.com/form");
    lab.focus_page();
    lab.observer.top("f.remove()");
    assert_eq!(lab.pin(&lab.request(top, &frame, Mode::Password, Some(origin))), refused("frame-changed"));
}

const TOP_CHANGES: [&str; 11] = [
    "document.body.insertAdjacentHTML('beforeend','<input id=topfield>'); topfield.focus()",
    "f.style.display = 'none'",
    "f.style.opacity = '0'",
    "f.setAttribute('sandbox', 'allow-scripts')",
    "f.setAttribute('src', f.src + '?again')",
    "f.remove()",
    "history.pushState(null, '', location.pathname + '?next')",
    // The first state comes back, but the pin does not.
    "{const u = location.href; history.pushState(null, '', '/elsewhere'); history.replaceState(null, '', u)}",
    "f.setAttribute('name', 'other'); f.removeAttribute('name')",
    "f.setAttribute('sandbox', ''); f.removeAttribute('sandbox')",
    "{const e = f; e.remove(); document.body.prepend(e)}",
];
const FRAME_CHANGES: [&str; 3] = [
    "location.reload()",
    "location.hash = 'moved'",
    "password.outerHTML = '<input id=password type=password autocomplete=current-password>'",
];

fn changes_of_a_frame_or_its_owner_refuse(lab: &Lab) {
    for (path, origin) in [("/inproc", "https://sso.example.com"), ("/oopif", "https://auth.example.com")] {
        let top = format!("{LOGIN}{path}");
        let changes = TOP_CHANGES.map(|change| (true, change)).into_iter();
        for (in_top, change) in changes.chain(FRAME_CHANGES.map(|change| (false, change))) {
            let frame = lab.open(&top, &format!("{origin}/form"));
            lab.focus(&frame, "#password");
            let pinned = lab.pin(&lab.request(&top, &frame, Mode::Password, Some(origin))).unwrap();
            if in_top {
                lab.observer.top(change)
            } else {
                lab.observer.frame(&frame, change)
            };
            sleep(Duration::from_millis(100));
            assert!(lab.fill(&pinned, Mode::Password, origin).is_err(), "{path} {change}");
            assert!(!lab.observer.secret_anywhere(), "{path} {change}");
        }
    }
}

fn a_frame_change_during_the_last_checks_refuses(lab: &Lab) {
    let check = include_str!("../assets/page_scripts/frame_owner_check.js");
    let (top, origin) = ("https://login.example.com/oopif", "https://auth.example.com");
    for (in_top, change) in [
        (true, "f.style.visibility='hidden'"),
        (true, "document.body.insertAdjacentHTML('beforeend','<input id=topfield>'); topfield.focus()"),
        (false, "history.pushState(null, '', '/elsewhere')"),
    ] {
        let frame = lab.open(top, "https://auth.example.com/form");
        lab.focus(&frame, "#password");
        let pinned = lab.pin(&lab.request(top, &frame, Mode::Password, Some(origin))).unwrap();
        lab.before(check, move |page| {
            if in_top {
                page.top(change)
            } else {
                page.frame(&frame, change)
            };
        });
        assert!(lab.fill(&pinned, Mode::Password, origin).is_err(), "{change}");
        assert!(lab.race.lock().is_none(), "the race did not run");
        assert!(!lab.observer.secret_anywhere(), "{change}");
    }
}

const SECRET_URL: &str = "https://login.example.com/secret";

fn read_pins_take_one_plain_visible_text(lab: &Lab) {
    let refusal = Err(PinError::Target(TargetError::Unavailable));
    let frame = lab.open(SECRET_URL, SECRET_URL);
    let read = |selector: &str| {
        with(&lab.request(SECRET_URL, &frame, Mode::Read, None), json!({ "selector": selector }))
    };
    for selector in ["#secret", "#twin", "#tok", "body input#tok:nth-of-type(1)"] {
        lab.focus(&frame, selector);
        let pinned = lab.pin(&read(selector)).unwrap();
        assert!(!pinned.to_string().contains(VALUE));
        assert_eq!(lab.read(&pinned, LOGIN).unwrap(), VALUE, "{selector}");
        assert!(lab.read(&pinned, LOGIN).is_err());
    }
    let unsafe_elements = [
        "#multi",
        "#spaced",
        "#empty",
        "#invisible",
        "#transparent",
        "#wrapper",
        "#writable",
        "#covered",
        "#clipped",
        "#indented",
        "#halfclip",
        "#clear",
        "#tiny",
        "#masked",
        ".dup",
        "#pw",
        "#missing",
    ];
    for selector in unsafe_elements {
        if [".dup", "#missing", "#invisible"].contains(&selector) {
            lab.focus(&frame, "#secret");
        } else {
            lab.focus(&frame, selector);
        }
        assert_eq!(lab.pin(&read(selector)), refusal, "{selector}");
    }
    // A selector that tests the value refuses, true or false.
    lab.focus(&frame, "#tok");
    for selector in ["input[value^=\"Synth\"]", "input[value^=\"nope\"]", "#twin ~ #tok", "#tok,#twin"] {
        assert_eq!(lab.pin(&read(selector)), refusal, "{selector}");
    }
    assert_eq!(lab.pin(&read("#secret")), refusal);
    lab.observer.frame(&frame, "document.getElementById('tok').select()");
    assert_eq!(lab.pin(&read("#tok")), refusal);
    // A login that is not of this origin gets nothing.
    let frame = lab.open(SECRET_URL, SECRET_URL);
    lab.focus(&frame, "#secret");
    let request = with(&lab.request(SECRET_URL, &frame, Mode::Read, None), json!({"selector": "#secret"}));
    let pinned = lab.pin(&request).unwrap();
    assert!(lab.read(&pinned, "https://sso.example.com").is_err());
}

fn a_changed_text_is_not_read(lab: &Lab) {
    for (selector, change) in [
        ("#secret", "document.getElementById('secret').textContent = 'other'"),
        ("#secret", "document.getElementById('secret').setAttribute('data-x', '1')"),
        ("#secret", "document.getElementById('secret').remove()"),
        ("#secret", "document.getElementById('tok').focus()"),
        ("#secret", "document.getElementById('secret').firstChild.appendData(' ')"),
        ("#secret", "document.body.contentEditable = 'true'"),
        ("#secret", "history.pushState(null, '', '/secret?moved')"),
        ("#tok", "document.getElementById('tok').value = ' ' + document.getElementById('tok').value"),
    ] {
        let frame = lab.open(SECRET_URL, SECRET_URL);
        lab.focus(&frame, selector);
        let request =
            with(&lab.request(SECRET_URL, &frame, Mode::Read, None), json!({ "selector": selector }));
        let pinned = lab.pin(&request).unwrap();
        lab.observer.frame(&frame, change);
        assert!(lab.read(&pinned, LOGIN).is_err(), "{change}");
    }
}

fn read_pins_in_child_frames_need_one_site(lab: &Lab) {
    let (top, origin) = ("https://login.example.com/secret-frame", "https://sso.example.com");
    let frame = lab.open(top, "https://sso.example.com/secret");
    lab.focus(&frame, "#secret");
    let request = with(&lab.request(top, &frame, Mode::Read, Some(origin)), json!({"selector": "#secret"}));
    let pinned = lab.pin(&request).unwrap();
    assert_eq!(lab.read(&pinned, origin).unwrap(), VALUE);
    let (top, origin) = ("https://login.example.com/secret-cross-site-frame", "https://evil.example.net");
    let frame = lab.open(top, "https://evil.example.net/secret");
    lab.focus(&frame, "#secret");
    let request = with(&lab.request(top, &frame, Mode::Read, Some(origin)), json!({"selector": "#secret"}));
    assert_eq!(lab.pin(&request), refused("frame-cross-site"));
}

fn a_setup_code_is_read_from_its_picture(lab: &Lab) {
    let url = "https://login.example.com/code";
    let frame = lab.open(url, url);
    lab.focus(&frame, "#qr");
    let read =
        with(&lab.request(url, &frame, Mode::Read, None), json!({"selector": "#qr", "read_kind": "qr"}));
    let pinned = lab.pin(&read).unwrap();
    assert!(!pinned.to_string().contains("JBSW"));
    assert_eq!(lab.read(&pinned, LOGIN).unwrap(), KEY_URI);
    let pinned = lab.pin(&read).unwrap();
    lab.observer.frame(&frame, "document.querySelector('#qr path').remove()");
    assert!(lab.read(&pinned, LOGIN).is_err());
}

fn a_card_frame_holds_until_the_shop_changes(lab: &Lab) {
    for (path, origin, in_process) in
        [("/shop", "https://evil.example.net", false), ("/shop-same-site", "https://sso.example.com", true)]
    {
        let top_url = format!("{LOGIN}{path}");
        for change in [
            "f.style.opacity = '0'",
            "f.style.pointerEvents = 'none'",
            "f.remove()",
            "history.pushState(null, '', '/other')",
            "document.body.insertAdjacentHTML('beforeend', '<div style=\"position:fixed;inset:0\"></div>')",
        ] {
            let frame = lab.open(&top_url, &format!("{origin}/card"));
            lab.focus(&frame, "#number");
            let target = FrameTarget {
                page_id: lab.observer.page.clone(),
                frame_id: frame.clone(),
                top_url: top_url.clone(),
                frame_url: format!("{origin}/card"),
                frame_url_sha256: None,
                selector: "#number".into(),
                field: "cc-number".into(),
            };
            let options = PinOptions { identity: false, purpose: None, allow_autocomplete_off: false };
            let profile = Profile::Folder(lab.profile.clone());
            let mut browser = endpoint::open(&profile, endpoint::endpoint, LIMITS).unwrap();
            let session = cdp::attach(&mut *browser, &lab.observer.page).unwrap();
            let clock = Clock::monotonic();
            let mut pin = |target: &FrameTarget| {
                card_processor::pin(&mut *browser, &session, target, &PIN_SCRIPT, &options, &clock, None)
            };
            let other = FrameTarget { selector: "#missing".into(), ..target.clone() };
            assert!(pin(&other).is_err());
            let pinned = pin(&target).unwrap();
            assert_eq!(pinned.proof.in_process, in_process, "{path}");
            assert_eq!(card_processor::check(&mut *browser, &pinned, &target), Ok(Held::Yes));
            lab.observer.top(change);
            assert_ne!(
                card_processor::check(&mut *browser, &pinned, &target),
                Ok(Held::Yes),
                "{path} {change}"
            );
        }
    }
}

fn a_shape_names_the_reasons_and_has_no_value(lab: &Lab) {
    let profile = Profile::Folder(lab.profile.clone());
    let connector: Connector = Box::new(|profile| endpoint::open(profile, endpoint::endpoint, LIMITS));
    let capture = |top: &str,
                   frame: &str,
                   frame_url: &str,
                   selector: &str,
                   kind: &str,
                   field: &str,
                   approved: &[&str]| {
        let approved: Vec<String> = approved.iter().map(|&origin| origin.to_owned()).collect();
        let approved = || approved.clone();
        let source =
            ShapeSource { profile: Some(&profile), slots: None, connector: &connector, approved: &approved };
        let request = json!({"action": "capture-page-shape", "shape_protocol": 1, "page_id": lab.observer.page,
                             "frame_id": frame, "top_url": top, "frame_url": frame_url, "selector": selector,
                             "kind": kind, "field": field});
        let found = page_shape::capture(&source, &object(request), None).unwrap();
        assert!(!found.to_string().contains("Synthetic"));
        found
    };
    let frame = lab.open(FORM_URL, FORM_URL);
    lab.focus(&frame, "#password");
    lab.observer.top("password.value = 'Synthetic'");
    let found = capture(FORM_URL, &frame, FORM_URL, "#password", "password", "password", &[]);
    assert_eq!((&found["reasons"], &found["top_origin"]), (&json!([]), &json!(LOGIN)));
    assert_eq!(found["shape"]["target"]["attributes"]["type"], "password");
    lab.observer.top("password.style.opacity = '0'; password.autocomplete = 'off'");
    let found = capture(FORM_URL, &frame, FORM_URL, "#password", "password", "password", &[]);
    assert_eq!(found["reasons"], json!(["token-off", "field-hidden"]), "{found}");
    let (top, card) = ("https://login.example.com/shop", "https://evil.example.net/card");
    let frame = lab.open(top, card);
    lab.focus(&frame, "#number");
    let found = capture(top, &frame, card, "#number", "card", "cc-number", &["https://evil.example.net"]);
    assert_eq!((&found["reasons"], &found["frame_origin"]), (&json!([]), &json!("https://evil.example.net")));
    let found = capture(top, &frame, card, "#number", "card", "cc-number", &[]);
    assert_ne!(found["reasons"], json!([]));
}

/// A pin of one checkout field, and its fill.
struct Checkout<'a, K> {
    lab: &'a Lab,
    fields: &'a BrowserFields<K>,
    top: &'a str,
    frame_url: &'a str,
    frame: String,
    approved: Vec<String>,
}

impl<'a, K: FieldKind> Checkout<'a, K> {
    fn open(lab: &'a Lab, fields: &'a BrowserFields<K>, top: &'a str, frame_url: &'a str) -> Self {
        let frame = lab.open(top, frame_url);
        lab.focus_page();
        Checkout { lab, fields, top, frame_url, frame, approved: Vec::new() }
    }

    fn pin(&self, field: &str, selector: &str, changes: Value) -> Result<String, PinError> {
        let kind = self.fields.kind().name();
        let mut request = json!({"action": format!("pin-{kind}-target"), "page_id": self.lab.observer.page,
                                 "frame_id": self.frame, "top_url": self.top, "frame_url": self.frame_url,
                                 "selector": selector, "field": field});
        request[format!("{kind}_protocol")] = json!(1);
        let approved = || self.approved.clone();
        let context = PinContext { approved: &approved, passed: None };
        let pinned = self.fields.pin(&with(&object(request), changes), context)?;
        assert_eq!((&pinned["field"], &pinned["expires_in"]), (&json!(field), &json!(30)));
        Ok(pinned["target"].as_str().unwrap().to_owned())
    }

    fn fill_with(&self, token: &str, value: &str, field: &str, deadline: f64, notify_page: bool) -> String {
        let approved = || self.approved.clone();
        let pin = self.fields.take(token).unwrap();
        let deadline = Some(clock::monotonic() + deadline);
        let fill = Fill { value, field, ready: &|| true, deadline, notify_page, approved: &approved };
        let answer = self.fields.fill(pin, &fill);
        assert!(!answer.to_string().contains(value), "{answer}");
        assert!(self.fields.take(token).is_err());
        if answer["ok"] == true {
            assert_eq!(answer["filled"], field);
            return "filled".into();
        }
        answer["delivery"].as_str().unwrap().into()
    }

    fn fill(&self, token: &str, value: &str, field: &str) -> String {
        self.fill_with(token, value, field, 25.0, false)
    }

    fn value(&self, selector: &str) -> Value {
        self.lab.observer.frame(&self.frame, &format!("document.querySelector('{selector}').value"))
    }
}

const CHECKOUT_URL: &str = "https://login.example.com/checkout";

fn a_card_pin_fills_only_its_field(lab: &Lab) {
    let page = Checkout::open(lab, &lab.cards, CHECKOUT_URL, CHECKOUT_URL);
    for (field, selector, value) in
        [("cc-number", "#number", NUMBER), ("cc-csc", "#csc", "123"), ("cc-exp-year", "#years", "2031")]
    {
        let token = page.pin(field, selector, json!({})).unwrap();
        assert_eq!(page.fill(&token, value, field), "filled", "{field}");
        assert_eq!(page.value(selector), value);
    }
    let purpose = json!({"field_purpose": "cc-exp-month"});
    let token = page.pin("cc-exp-month", "#month", purpose.clone()).unwrap();
    assert_eq!(page.fill(&token, "09", "cc-exp-month"), "filled");
    assert_eq!(lab.observer.top("month.textContent + months.hidden"), "09true");
    // No option names this month: the choice stays.
    let token = page.pin("cc-exp-month", "#month", purpose).unwrap();
    assert_eq!(page.fill(&token, "12", "cc-exp-month"), "not-started");
    assert_eq!(lab.observer.top("month.textContent"), "09");
    let token = page.pin("cc-name", "#plain", json!({"field_purpose": "cc-name"})).unwrap();
    assert_eq!(page.fill(&token, "Synthetic Person", "cc-name"), "filled");
    assert_eq!(lab.observer.top("[tel, mail, born, otp, secret].every(e => !e.value)"), true);
    for (field, selector, changes, reason) in [
        ("cc-number", "#plain", json!({}), "token-missing"),
        ("cc-number", "#csc", json!({}), "token-conflict"),
        ("cc-number", "#missing", json!({}), "selector-none"),
        ("cc-number", "input", json!({}), "selector-many"),
        ("cc-number", "#number", json!({"top_url": format!("{CHECKOUT_URL}#x")}), "page-changed"),
        ("cc-number", "#number", json!({"frame_id": "0"}), "frame-changed"),
    ] {
        let refused = Err(PinError::Target(TargetError::Refused(reason)));
        assert_eq!(page.pin(field, selector, changes), refused, "{selector}");
    }
}

fn a_changed_card_field_gets_no_value(lab: &Lab) {
    let empty = "Array.from(document.querySelectorAll('input')).every(e => !e.value)";
    for change in [
        "number.outerHTML = '<input id=number autocomplete=cc-number>'",
        "number.autocomplete = 'cc-csc'",
        "number.disabled = true",
        "number.style.opacity = '0'",
        "document.body.style.mixBlendMode = 'multiply'",
        "document.body.insertAdjacentHTML('beforeend', '<div style=\"position:fixed;inset:0\"></div>')",
        "document.body.insertAdjacentHTML('beforeend', '<input id=number>')",
        "history.pushState(null, '', '/checkout?next')",
        "location.reload()",
    ] {
        for late in [false, true] {
            let page = Checkout::open(lab, &lab.cards, CHECKOUT_URL, CHECKOUT_URL);
            let token = page.pin("cc-number", "#number", json!({})).unwrap();
            if late {
                lab.before(browser_card::FILL, move |page| drop(page.top(change)));
            } else {
                lab.observer.top(change);
            }
            assert_ne!(page.fill(&token, NUMBER, "cc-number"), "filled", "{change} {late}");
            assert!(lab.race.lock().is_none(), "the race did not run");
            wait("a page", || {
                lab.observer.evaluate(json!({ "expression": empty }), &lab.observer.session).ok()
            });
            assert_eq!(lab.observer.top(empty), true, "{change} {late}");
        }
    }
    // A page that changes the value back makes the result uncertain.
    let page = Checkout::open(lab, &lab.cards, CHECKOUT_URL, CHECKOUT_URL);
    lab.observer.top("number.addEventListener('input', () => { number.value = '' })");
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "uncertain");
    // A busy page runs the fill only after its time.
    let page = Checkout::open(lab, &lab.cards, CHECKOUT_URL, CHECKOUT_URL);
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    lab.before(browser_card::FILL, |page| {
        page.top("setTimeout(()=>{const end=performance.now()+900;while(performance.now()<end){}},0)");
    });
    assert_ne!(page.fill_with(&token, NUMBER, "cc-number", 0.6, false), "filled");
    assert_eq!(page.value("#number"), "");
    // Another value of the script cannot name the field that it is for.
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    assert_eq!(page.fill(&token, "123", "cc-csc"), "not-started");
    // A layer that takes no click does not refuse.
    lab.observer.top(
        "document.body.insertAdjacentHTML('beforeend', \
         '<div style=\"position:fixed;inset:0;background:#fff;pointer-events:none\"></div>')",
    );
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "filled");
}

fn a_card_fills_in_a_frame_of_the_shop_or_a_processor(lab: &Lab) {
    let same_site = ("https://login.example.com/shop-same-site", "https://sso.example.com/card");
    let page = Checkout::open(lab, &lab.cards, same_site.0, same_site.1);
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "filled");
    assert_eq!(page.value("#number"), NUMBER);
    // Another site needs the user's choice, at the pin and at the fill.
    let other = ("https://login.example.com/shop", "https://evil.example.net/card");
    let mut page = Checkout::open(lab, &lab.cards, other.0, other.1);
    let refused = Err(PinError::Target(TargetError::Refused("frame-not-processor")));
    assert_eq!(page.pin("cc-number", "#number", json!({})), refused);
    page.approved = vec!["https://evil.example.net".into()];
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    page.approved.clear();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "not-started");
    assert_eq!(page.value("#number"), "");
    page.approved = vec!["https://evil.example.net".into()];
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "filled");
    assert_eq!(page.value("#number"), NUMBER);
}

fn a_card_fills_in_a_form_posted_to_a_processor(lab: &Lab) {
    let top = "https://login.example.com/posted";
    let options = json!({"field_purpose": "cc-number", "allow_autocomplete_off": true});
    let page = Checkout::open(lab, &lab.cards, top, HOSTED_URL);
    for changes in [json!({}), json!({"field_purpose": "cc-number"})] {
        assert_eq!(
            page.pin("cc-number", "#number", changes),
            Err(PinError::Target(TargetError::Refused("token-off")))
        );
    }
    let token = page.pin("cc-number", "#number", options.clone()).unwrap();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "filled");
    assert_eq!((page.value("#number"), page.value("#other")), (json!(NUMBER), json!("")));
    for (in_top, change) in [
        (true, "post.remove()"),
        (true, "post.method = 'get'"),
        (true, "post.target = 'other'"),
        (true, "post.action = 'https://evil.example.net/card'"),
        (true, "post.after(post.cloneNode())"),
        (true, "f.name = 'other'"),
        (true, "f.style.opacity = '0'"),
        (
            true,
            "document.body.insertAdjacentHTML('beforeend', '<div style=\"position:fixed;inset:0\"></div>')",
        ),
        (false, "number.autocomplete = 'cc-csc'"),
        (false, "number.replaceWith(number.cloneNode())"),
        (
            false,
            "document.body.insertAdjacentHTML('beforeend', '<div style=\"position:fixed;inset:0\"></div>')",
        ),
    ] {
        let page = Checkout::open(lab, &lab.cards, top, HOSTED_URL);
        let token = page.pin("cc-number", "#number", options.clone()).unwrap();
        if in_top {
            lab.observer.top(change)
        } else {
            lab.observer.frame(&page.frame, change)
        };
        assert_eq!(page.fill(&token, NUMBER, "cc-number"), "not-started", "{change}");
        assert_eq!(page.value("#number"), "", "{change}");
    }
}

fn an_identity_pin_needs_the_focus(lab: &Lab) {
    let page = Checkout::open(lab, &lab.identities, CHECKOUT_URL, CHECKOUT_URL);
    for (field, selector, value) in [
        ("tel", "#tel", "+15550100128"),
        ("email", "#mail", "person@example.test"),
        ("bday", "#born", "1990-02-03"),
    ] {
        assert!(page.pin(field, selector, json!({})).is_err(), "{field}");
        lab.focus(&page.frame, selector);
        let token = page.pin(field, selector, json!({})).unwrap();
        assert_eq!(page.fill(&token, value, field), "filled", "{field}");
        assert_eq!(page.value(selector), value);
    }
    lab.focus(&page.frame, "#plain");
    let token = page.pin("name", "#plain", json!({"field_purpose": "name"})).unwrap();
    assert_eq!(page.fill_with(&token, "Synthetic Person", "name", 25.0, true), "filled");
    assert_eq!(page.value("#plain"), "Synthetic Person");
    // The focus goes to another field after the pin.
    lab.observer.top("tel.value = ''");
    lab.focus(&page.frame, "#tel");
    let token = page.pin("tel", "#tel", json!({})).unwrap();
    lab.focus(&page.frame, "#plain");
    assert_eq!(page.fill(&token, "+15550100128", "tel"), "not-started");
    assert_eq!(page.value("#tel"), "");
}

fn an_identity_goes_to_a_processor_only_by_choice(lab: &Lab) {
    let (top, frame) = ("https://login.example.com/shop", "https://evil.example.net/card");
    let mut page = Checkout::open(lab, &lab.identities, top, frame);
    lab.observer.frame(&page.frame, "number.autocomplete = 'postal-code'");
    lab.focus(&page.frame, "#number");
    page.approved = vec!["https://evil.example.net".into()];
    let cross = Err(PinError::Target(TargetError::Refused("frame-cross-site")));
    assert_eq!(page.pin("postal-code", "#number", json!({})), cross);
    let token = page.pin("postal-code", "#number", json!({"address_processor": true})).unwrap();
    assert_eq!(page.fill(&token, "12345", "postal-code"), "filled");
    assert_eq!(page.value("#number"), "12345");
}

fn a_phone_digit_goes_to_its_own_box(lab: &Lab) {
    let url = "https://login.example.com/digits";
    let page = Checkout::open(lab, &lab.identities, url, url);
    let digit = |place: i64, count: i64| json!({"phone_digit": place, "of_last": count});
    let shown = || lab.observer.top("[a, b, c, d].map(e => e.value).join()");
    lab.focus(&page.frame, "#a");
    for wrong in [digit(2, 4), digit(1, 6)] {
        let refused = Err(PinError::Target(TargetError::Refused("field-place")));
        assert_eq!(page.pin("tel", "#a", wrong), refused);
    }
    let token = page.pin("tel", "#a", digit(1, 4)).unwrap();
    assert_eq!(page.fill(&token, "0128", "tel"), "filled");
    assert_eq!(shown(), "0,,2,8");
    lab.focus(&page.frame, "#b");
    let token = page.pin("tel", "#b", digit(2, 4)).unwrap();
    assert_eq!(page.fill(&token, "0128", "tel"), "filled");
    assert_eq!(shown(), "0,1,2,8");
    lab.observer.top("a.value = b.value = ''");
    lab.focus(&page.frame, "#a");
    // The page asks about another number, or the number is too short.
    for value in ["4799", "28"] {
        let token = page.pin("tel", "#a", digit(1, 4)).unwrap();
        assert_eq!(page.fill(&token, value, "tel"), "not-started");
    }
    let token = page.pin("tel", "#a", digit(1, 4)).unwrap();
    lab.observer.top("a.maxLength = 2");
    assert_eq!(page.fill(&token, "0128", "tel"), "not-started");
    assert_eq!(shown(), ",,2,8");
}

fn a_code_goes_only_to_the_focused_input(lab: &Lab) {
    let page = Checkout::open(lab, &lab.codes, CHECKOUT_URL, CHECKOUT_URL);
    assert!(page.pin("one-time-code", "#otp", json!({})).is_err());
    lab.focus(&page.frame, "#born");
    assert!(page.pin("one-time-code", "#born", json!({})).is_err());
    lab.focus(&page.frame, "#secret");
    assert!(page.pin("webhook-url", "#secret", json!({})).is_err());
    lab.focus(&page.frame, "#short");
    let token = page.pin("one-time-code", "#short", json!({})).unwrap();
    assert_eq!(page.fill(&token, "050471", "one-time-code"), "not-started");
    lab.focus(&page.frame, "#otp");
    let token = page.pin("one-time-code", "#otp", json!({})).unwrap();
    assert_eq!(page.fill(&token, "050471", "one-time-code"), "filled");
    assert_eq!((page.value("#otp"), page.value("#short")), (json!("050471"), json!("")));
    let address = "https://hooks.example.test/synthetic";
    let token = page.pin("webhook-url", "#otp", json!({})).unwrap();
    assert_eq!(page.fill(&token, address, "webhook-url"), "filled");
    assert_eq!(page.value("#otp"), address);
}

fn a_pin_uses_a_connection_that_another_process_made(lab: &Lab) {
    let endpoint = browser_card::browser_endpoint(&lab.profile, &[]).unwrap();
    let pass = || {
        let socket = cdp::connect(endpoint.port).unwrap();
        // The other process can leave its connection in this mode.
        socket.set_nonblocking(true).unwrap();
        Profile::Live(Arc::new(PassedDevTools::new(socket.into(), endpoint.path.clone())))
    };
    let cards = BrowserCards::new(Some(pass()), None, Clock::monotonic());
    let page = Checkout::open(lab, &cards, CHECKOUT_URL, CHECKOUT_URL);
    let token = page.pin("cc-number", "#number", json!({})).unwrap();
    assert_eq!(page.fill(&token, NUMBER, "cc-number"), "filled");
    assert_eq!(page.value("#number"), NUMBER);
    // One connection serves one pin.
    assert_eq!(page.pin("cc-number", "#number", json!({})), Err(PinError::Target(TargetError::Unavailable)));
}

type Part = fn(&Lab);

/// Run each part in one browser. One failed part does not hide the others, and the browser closes in every case.
fn run(parts: &[(&str, Part)]) {
    let Some(lab) = Lab::start() else {
        assert!(std::env::var_os("AKDBX_REQUIRE_CARD_CHROMIUM").is_none(), "Chrome and Xvfb are necessary");
        eprintln!("skipped: Chrome or Xvfb is not installed");
        return;
    };
    let mut failed = Vec::new();
    for (name, part) in parts {
        let started = Instant::now();
        lab.race.lock().take();
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| part(&lab))).is_err() {
            failed.push(name);
        }
        eprintln!("{name}: {:.1} s", started.elapsed().as_secs_f64());
    }
    assert!(failed.is_empty(), "failed: {failed:?}");
}

macro_rules! parts {
    ($($name:ident),+ $(,)?) => { run(&[$((stringify!($name), $name)),+]) };
}

#[test]
fn the_main_document_in_a_real_browser() {
    parts!(
        main_document_fills,
        wrong_requests_refuse,
        changes_after_the_pin_refuse,
        a_change_just_before_the_write_refuses,
        a_login_writes_both_fields_before_any_page_handler,
        a_page_without_the_focus_has_one_reason,
        codes_fill_only_as_a_whole,
        a_split_code_fills_one_digit_into_each_box,
        other_groups_of_boxes_get_no_digit,
        a_changed_box_ends_the_pin_of_a_split_code,
        a_page_that_stops_a_split_code_gets_no_more_digits,
    );
}

#[test]
fn child_frames_in_a_real_browser() {
    parts!(
        child_frames_fill_only_their_own_fields,
        hostile_and_sandboxed_routes_refuse,
        a_wrong_route_refuses,
        changes_of_a_frame_or_its_owner_refuse,
        a_frame_change_during_the_last_checks_refuses,
    );
}

#[test]
fn reads_cards_and_shapes_in_a_real_browser() {
    parts!(
        read_pins_take_one_plain_visible_text,
        a_changed_text_is_not_read,
        read_pins_in_child_frames_need_one_site,
        a_setup_code_is_read_from_its_picture,
        a_card_frame_holds_until_the_shop_changes,
        a_shape_names_the_reasons_and_has_no_value,
    );
}

#[test]
fn checkout_fields_in_a_real_browser() {
    parts!(
        a_card_pin_fills_only_its_field,
        a_changed_card_field_gets_no_value,
        a_card_fills_in_a_frame_of_the_shop_or_a_processor,
        a_card_fills_in_a_form_posted_to_a_processor,
        an_identity_pin_needs_the_focus,
        an_identity_goes_to_a_processor_only_by_choice,
        a_phone_digit_goes_to_its_own_box,
        a_code_goes_only_to_the_focused_input,
        a_pin_uses_a_connection_that_another_process_made,
    );
}

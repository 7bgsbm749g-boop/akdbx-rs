//! The route with a synthetic device: a scene answers for the helper and for the DevTools sockets.

mod apps;
mod pages;
mod structured;
#[cfg(unix)]
mod transport;

use super::adb::{Answer, Request};
use super::devtools::{
    CHROME_SOCKET, KEY_PROOF, PAGE_FIELD, PAGE_FIELDS, PAGE_STATE, PageConnection, QUICK_STATE,
};
use super::pins::DeviceLink;
use super::*;
use crate::clock::Clock;
use crate::target_error::DeliveryError;
use crate::testing::{private_folder, write_private};
use indexmap::IndexMap;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

const SECRET: &str = "Synthetic-Android-Password-1";
const BOOT: &str = "e3ca56e3-b6ce-4760-80c6-89a1b43369ed";
const PACKAGE: &str = "com.example.app";
const SOCKET: &str = "webview_devtools_remote_3470";

fn signer() -> String {
    "AB".repeat(32)
}

fn origin(url: &str) -> Origin {
    site_url::https_origin(url).unwrap()
}

fn object(value: Value) -> Object {
    let Value::Object(object) = value else { panic!("an object") };
    object
}

/// Change the given keys of an object.
fn with(mut value: Value, changes: Value) -> Value {
    value.as_object_mut().unwrap().extend(object(changes));
    value
}

fn context(changes: Value) -> Value {
    let context = json!({
        "address_bar": null, "boot_id": BOOT, "sdk": 35, "speak_password": false, "window_id": 7,
        "window_title": "Sign in", "package": PACKAGE, "activity": "com.example.app/.Login", "task_id": 12,
        "user_id": 0, "signers": [signer()], "signer_lineage": [signer()], "debuggable": false, "system_app": false,
    });
    with(context, changes)
}

fn chrome(address_bar: Value) -> Value {
    let google = answers::GOOGLE_SIGNER;
    context(
        json!({"package": CHROME_PACKAGE, "activity": answers::CHROME_ACTIVITIES[1], "address_bar": address_bar,
                   "signers": [google], "signer_lineage": [google]}),
    )
}

fn google_sign_in(changes: Value) -> Value {
    let current = "5F2391277B1DBD489000467E4C2FA6AF802430080457DCE2F618992E9DFB5402";
    let lineage = [answers::GOOGLE_SIGNER, &"7C".repeat(32), current];
    let google = json!({"package": GMS_PACKAGE, "activity": answers::GMS_SIGN_IN_ACTIVITY, "signers": [current],
                        "signer_lineage": lineage});
    with(context(google), changes)
}

fn field(id: &str, password: bool, changes: Value) -> Value {
    let field = json!({
        "window_id": 7, "node_id": id, "class": "android.widget.EditText", "view_id": null, "package": PACKAGE,
        "hint": if password { "Password" } else { "Email" }, "label": null, "password": password, "editable": true,
        "enabled": true, "visible": true, "focused": false, "has_text": false,
        "input_type": if password { 129 } else { 33 }, "bounds": [0, 0, 10, 10], "web": false,
    });
    with(field, changes)
}

fn app_fields() -> Vec<Value> {
    vec![field("21", false, json!({})), field("22", true, json!({}))]
}

fn web_fields() -> Vec<Value> {
    let web = || json!({"web": true, "in_frame": false});
    vec![field("21", false, web()), field("22", true, web())]
}

/// A Digital Asset Links file that names one app.
fn statements(package: &str, signer: &str, relation: &str) -> Vec<u8> {
    let print: Vec<_> = signer.as_bytes().chunks(2).map(|pair| str::from_utf8(pair).unwrap()).collect();
    json!([{"relation": [relation], "target": {"namespace": "android_app", "package_name": package,
                                               "sha256_cert_fingerprints": [print.join(":")]}}])
    .to_string()
    .into_bytes()
}

/// Only example.com names the synthetic app.
fn linked(site: &Origin) -> io::Result<Vec<u8>> {
    let named = site.to_string() == "https://example.com";
    let relation = "delegate_permission/common.get_login_creds";
    Ok(if named { statements(PACKAGE, &signer(), relation) } else { b"[]".to_vec() })
}

fn unlinked(_: &Origin) -> io::Result<Vec<u8>> {
    Ok(b"[]".to_vec())
}

type Hook = Box<dyn FnMut(&str) + Send>;

/// What the device shows, and everything that it received.
struct Scene {
    context: Value,
    fields: Vec<Value>,
    boot: String,
    /// Answers that replace the usual ones, by operation.
    answers: IndexMap<&'static str, Value>,
    /// The DevTools sockets of the focused app; `None` refuses the connection.
    sockets: IndexMap<String, Option<Arc<Mutex<Browser>>>>,
    opened: Vec<String>,
    requests: Vec<Value>,
    codes: Vec<String>,
    /// Runs before each answer.
    before: Option<Hook>,
}

impl Scene {
    fn of(&self, operation: &str) -> Vec<Value> {
        self.requests.iter().filter(|request| request["op"] == operation).cloned().collect()
    }

    fn typed(&self) -> Vec<String> {
        self.of("type").iter().map(|request| request["value"].as_str().unwrap().to_owned()).collect()
    }

    fn answer(&mut self, request: &Value) -> Value {
        let operation = request["op"].as_str().unwrap();
        if let Some(before) = &mut self.before {
            before(operation);
        }
        if let Some(answer) = self.answers.get(operation) {
            return answer.clone();
        }
        match operation {
            "probe" => json!({"ok": true, "boot_id": self.boot, "sdk": 35,
                              "speak_password": self.context["speak_password"]}),
            "context" | "inspect" => json!({"ok": true, "context": self.context, "fields": self.fields}),
            "webviews" => {
                json!({"ok": true, "context": self.context, "sockets": self.sockets.keys().collect::<Vec<_>>()})
            }
            "type" => json!({"ok": true, "complete": true, "started": true}),
            "check" => {
                let find = |id: &Value| self.fields.iter().find(|field| field["node_id"] == *id).cloned();
                match request["node_ids"].as_array().unwrap().iter().map(find).collect::<Option<Vec<_>>>() {
                    Some(fields) => json!({"ok": true, "context": self.context, "fields": fields}),
                    None => json!({"ok": false, "error": "field not found in the focused window"}),
                }
            }
            "fill" => {
                let result = |_| json!({"accepted": true, "confirmed": true});
                let results: Vec<_> = request["fields"].as_array().unwrap().iter().map(result).collect();
                json!({"ok": true, "delivered": true, "results": results})
            }
            "google_sign_in" => {
                let steps: &[&str] = if request["code"] == true {
                    &["email", "password", "code"]
                } else {
                    &["email", "password"]
                };
                json!({"ok": true, "steps": steps})
            }
            other => panic!("unexpected operation {other}"),
        }
    }
}

/// One page of a synthetic browser.
#[derive(Clone)]
struct FakePage {
    id: String,
    url: String,
    shown: bool,
    fields: Value,
}

/// A browser behind a DevTools socket.
struct Browser {
    pages: Vec<FakePage>,
    /// Whether the pinned element holds the focus.
    focused: bool,
    /// Whether the pinned element shows what the helper typed. False is a peer that is not the app, or a moved focus.
    shows_typed: bool,
    /// A peer that guesses instead.
    guess: Option<Value>,
    set_answer: Value,
    prepared: Value,
    hit_node: i64,
    covered_x: Option<i64>,
    listeners: Value,
    calls: Vec<(String, Value)>,
    /// The session and selector of each pin object.
    objects: IndexMap<String, (String, String)>,
    replies: VecDeque<Object>,
    connections: usize,
}

impl Browser {
    fn new(pages: &[(&str, &str)]) -> Self {
        let page = |(id, url): &(&str, &str)| FakePage {
            id: (*id).into(),
            url: (*url).into(),
            shown: true,
            fields: json!([{"selector": "#app_totp", "type": "text", "focused": true, "extra": SECRET}]),
        };
        Browser {
            pages: pages.iter().map(page).collect(),
            focused: true,
            shows_typed: true,
            guess: None,
            set_answer: json!(true),
            prepared: json!([-1, "text"]),
            hit_node: 7,
            covered_x: None,
            listeners: json!([]),
            calls: Vec::new(),
            objects: IndexMap::new(),
            replies: VecDeque::new(),
            connections: 0,
        }
    }

    /// The first arguments of all calls of a pin object's function.
    fn arguments_of(&self, function: &str) -> Vec<Value> {
        let declares = |call: &&(String, Value)| {
            call.1["functionDeclaration"].as_str().is_some_and(|text| text.contains(function))
        };
        self.calls.iter().filter(declares).map(|call| call.1["arguments"][0]["value"].clone()).collect()
    }

    fn received(&self, text: &str) -> bool {
        self.calls.iter().any(|call| call.1.to_string().contains(text))
    }

    fn page(&self, id: &str) -> Option<&FakePage> {
        self.pages.iter().find(|page| page.id == id)
    }

    fn answer(
        &mut self,
        method: &str,
        params: &Value,
        session: &str,
        typed: Option<String>,
    ) -> Option<Value> {
        self.calls.push((method.to_owned(), params.clone()));
        let value = |value: Value| Some(json!({"result": {"value": value}}));
        let target = session.strip_prefix("S-").unwrap_or_default().to_owned();
        match method {
            "Target.getTargets" => {
                let list = |page: &FakePage| json!({"targetId": page.id, "type": "page", "url": page.url});
                return Some(json!({"targetInfos": self.pages.iter().map(list).collect::<Vec<_>>()}));
            }
            "Target.attachToTarget" => {
                return Some(json!({"sessionId": format!("S-{}", params["targetId"].as_str()?)}));
            }
            "Page.getFrameTree" => {
                return Some(json!({"frameTree": {"frame": {"id": format!("F-{target}")}}}));
            }
            "Page.createIsolatedWorld" => {
                assert_eq!(params["frameId"], format!("F-{target}"));
                return Some(json!({"executionContextId": 100}));
            }
            "DOMDebugger.getEventListeners" => return Some(json!({"listeners": self.listeners})),
            "Runtime.releaseObject" => return Some(json!({})),
            "Runtime.evaluate" => {}
            "Runtime.callFunctionOn" => {
                let function = params["functionDeclaration"].as_str()?;
                let shown = || self.guess.clone().unwrap_or(json!(typed.filter(|_| self.shows_typed)));
                return match function {
                    text if text.contains("this.points()") => {
                        value(json!([{"rootX": 1}, {"rootX": 12}, {"rootX": 23}]))
                    }
                    text if text.contains("this.write(") => value(json!("filled")),
                    text if text.contains("this.focused") => value(json!(self.focused)),
                    text if text.contains("this.prepare()") => value(json!(true)),
                    text if text.contains("this.prepare(") => value(self.prepared.clone()),
                    text if text.contains("this.read") || text.contains("this.proof()") => value(shown()),
                    text if text.contains("this.set(") => value(self.set_answer.clone()),
                    text if text.contains("this.capture(") => value(json!("Synthetic read text")),
                    text if text.contains("this.dispose()") => Some(json!({"result": {}})),
                    other => panic!("unexpected function {other}"),
                };
            }
            other => panic!("unexpected method {other}"),
        }
        let page = self.page(&target)?.clone();
        match params["expression"].as_str()? {
            QUICK_STATE => value(json!(page.shown)),
            PAGE_STATE => {
                value(json!({"url": page.url, "shown": page.shown, "secure": page.url.starts_with("https:")}))
            }
            PAGE_FIELDS => value(page.fields),
            "this" => Some(json!({"result": {"objectId": "window"}})),
            "performance.now()" => value(json!(1000.0)),
            expression => {
                let selector = if expression.starts_with(KEY_PROOF) {
                    "structured".to_owned()
                } else {
                    let arguments =
                        expression.strip_prefix(PAGE_FIELD)?.strip_prefix('(')?.strip_suffix(')')?;
                    let arguments: Value = serde_json::from_str(&format!("[{arguments}]")).unwrap();
                    arguments[0].as_str()?.to_owned()
                };
                if selector == "#missing" {
                    return Some(json!({"result": {"type": "object"}, "exceptionDetails": {}}));
                }
                let id = format!("OBJ{}", self.objects.len());
                self.objects.insert(id.clone(), (session.to_owned(), selector));
                Some(json!({"result": {"type": "object", "objectId": id}}))
            }
        }
    }
}

struct FakeConnection {
    browser: Arc<Mutex<Browser>>,
    scene: Arc<Mutex<Scene>>,
}

impl PageConnection for FakeConnection {
    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        _: Duration,
    ) -> std::result::Result<Object, TargetError> {
        let typed = self.scene.lock().typed().pop();
        let answer = self.browser.lock().answer(method, &params, session.unwrap_or_default(), typed);
        answer.map(object).ok_or(TargetError::Unavailable)
    }

    fn post(&mut self, method: &str, params: Value, session: &str) -> std::result::Result<u64, TargetError> {
        let result = self.call(method, params, Some(session))?;
        let replies = &mut self.browser.lock().replies;
        let id = replies.len() as u64 + 40;
        // The replies come in the other order, with an event between them.
        replies.push_front(object(json!({"id": id, "result": result})));
        replies.push_front(object(json!({"method": "Target.targetInfoChanged"})));
        Ok(id)
    }

    fn receive(&mut self, _: Instant) -> std::result::Result<Object, TargetError> {
        self.browser.lock().replies.pop_front().ok_or(TargetError::Unavailable)
    }

    fn retained_node(&mut self, _: &str, _: &str) -> std::result::Result<i64, TargetError> {
        Ok(7)
    }

    fn hit(
        &mut self,
        _: &str,
        point: &Value,
        node: i64,
        frame: &str,
    ) -> std::result::Result<bool, TargetError> {
        assert!(frame.starts_with("F-"));
        let browser = self.browser.lock();
        let covered = browser.covered_x.is_some() && point["rootX"].as_i64() == browser.covered_x;
        Ok(node == if covered { 8 } else { browser.hit_node })
    }
}

impl Drop for FakeConnection {
    fn drop(&mut self) {
        self.browser.lock().connections -= 1;
    }
}

struct FakeLink(Arc<Mutex<Scene>>);

impl DeviceLink for FakeLink {
    fn helper(&self, request: &Request, _: bool, _: Duration, answer: Option<Answer<'_>>) -> Result<Object> {
        let request = request.value().clone();
        let result = self.0.lock().answer(&request);
        self.0.lock().requests.push(request.clone());
        if request["code"] == true {
            // The helper asks for the code only when the code field is ready.
            let line = answer.unwrap()("code")?.unwrap();
            let line = str::from_utf8(&line).unwrap();
            assert!(line.ends_with('\n'));
            let reply: Value = serde_json::from_str(line).unwrap();
            self.0.lock().codes.push(reply["code"].as_str().unwrap().to_owned());
        }
        Ok(object(result))
    }

    fn devtools(&self, socket: &str) -> Result<Box<dyn PageConnection>> {
        let mut scene = self.0.lock();
        scene.opened.push(socket.to_owned());
        let browser = scene.sockets.get(socket).cloned().flatten().ok_or(AndroidError::Failed)?;
        browser.lock().connections += 1;
        Ok(Box::new(FakeConnection { browser, scene: self.0.clone() }))
    }
}

/// The route with one synthetic device, named "phone".
struct Phone {
    targets: AndroidTargets,
    scene: Arc<Mutex<Scene>>,
    /// The seconds of the route's clock.
    now: Arc<Mutex<f64>>,
    _folder: TempDir,
}

const ADB: &str =
    if cfg!(windows) { r"C:\android\platform-tools\adb.exe" } else { "/opt/android/platform-tools/adb" };
const SDK: &str = if cfg!(windows) { r"C:\sdk" } else { "/opt/sdk" };

fn write_config(folder: &std::path::Path, devices: Value) -> PathBuf {
    let path = folder.join("android.json");
    write_private(&path, json!({"version": 1, "devices": devices}).to_string().as_bytes());
    path
}

fn device_entry() -> Value {
    json!({"adb": ADB, "adb_server_port": 5043, "serial": "emulator-5584"})
}

fn scripts() -> PageScripts {
    PageScripts {
        element: "ELEMENT".into(),
        code: "CODE".into(),
        code_arguments: vec![json!(6)],
        read: "READ".into(),
        is_read_selector: |selector| selector.starts_with('#'),
    }
}

impl Phone {
    fn new(context: Value, fields: Vec<Value>, fetch: fn(&Origin) -> io::Result<Vec<u8>>) -> Phone {
        let (guard, folder) = private_folder();
        let config = write_config(&folder, json!({"phone": device_entry()}));
        let scene = Arc::new(Mutex::new(Scene {
            context,
            fields,
            boot: BOOT.into(),
            answers: IndexMap::new(),
            sockets: IndexMap::new(),
            opened: Vec::new(),
            requests: Vec::new(),
            codes: Vec::new(),
            before: None,
        }));
        let now = Arc::new(Mutex::new(100.0));
        let clock = Clock::new({
            let now = now.clone();
            move || *now.lock()
        });
        let services = Services {
            fetch: Arc::new(fetch),
            ..Services::new(
                Arc::new(|_| panic!("no connection")),
                Arc::new(|_, _| panic!("no handshake")),
                scripts(),
                &["cc-name", "cc-number"],
                &["email", "tel-national"],
            )
        };
        let links = {
            let scene = scene.clone();
            move |_: &Device| -> Arc<dyn DeviceLink> { Arc::new(FakeLink(scene.clone())) }
        };
        let targets = AndroidTargets::with_links(Some(config), clock, services, Box::new(links));
        Phone { targets, scene, now, _folder: guard }
    }

    fn app() -> Phone {
        Phone::new(context(json!({})), app_fields(), linked)
    }

    /// Chrome with one tab, and a tab of another site that answers nothing.
    fn chrome(url: &str, address_bar: Value) -> (Phone, Arc<Mutex<Browser>>) {
        let mut browser = Browser::new(&[("T1", url), ("T2", "https://evil.example/")]);
        browser.pages[1].shown = false;
        let phone = Phone::new(chrome(address_bar), Vec::new(), linked);
        let browser = phone.add_socket(CHROME_SOCKET, browser);
        (phone, browser)
    }

    fn web_view(
        pages: &[(&str, &str)],
        fetch: fn(&Origin) -> io::Result<Vec<u8>>,
    ) -> (Phone, Arc<Mutex<Browser>>) {
        let phone = Phone::new(context(json!({})), web_fields(), fetch);
        let browser = phone.add_socket(SOCKET, Browser::new(pages));
        (phone, browser)
    }

    fn add_socket(&self, name: &str, browser: Browser) -> Arc<Mutex<Browser>> {
        let browser = Arc::new(Mutex::new(browser));
        self.scene.lock().sockets.insert(name.to_owned(), Some(browser.clone()));
        browser
    }

    fn inspect(&self, changes: Value) -> Result<Object> {
        self.targets.inspect(&object(with(json!({"action": "android-inspect", "device": "phone"}), changes)))
    }

    fn pin(&self, request: Value) -> Result<Object> {
        let base = json!({"action": "android-pin", "android_protocol": 1, "device": "phone"});
        self.targets.pin(&object(with(base, request)))
    }

    /// The text of a refused pin.
    fn pin_refusal(&self, request: Value) -> String {
        self.pin(request).unwrap_err().message().expect("a text").to_owned()
    }

    fn take(&self, pinned: &Object) -> AndroidPin {
        self.targets.take(pinned["target"].as_str().unwrap()).unwrap().unwrap()
    }

    fn fill(&self, pinned: &Object, values: &[&str]) -> std::result::Result<(), DeliveryError> {
        let pin = self.take(pinned);
        let mode = pin.mode;
        self.targets.deliver(pin, mode, values, &Checks::ready(&|| true))
    }
}

#[test]
fn capabilities_name_each_protocol_and_mode() {
    let phone = Phone::app();
    let shown = phone.targets.capabilities();
    assert_eq!(shown["android_fill_protocol"], 1);
    assert_eq!(shown["android_devices_configured"], true);
    assert_eq!(shown["android_fill_delivery"], DELIVERY);
    assert_eq!(shown["android_managed_emulators"], cfg!(target_os = "linux"));
    assert_eq!(shown["android_webview_modes"], json!(["login", "username", "password", "totp"]));
    assert!(!shown.contains_key("android_managed_devices"));
    assert_eq!(fill_reply_timeout(&shown), Some(FILL_REPLY_TIMEOUT));
    assert_eq!(fill_reply_timeout(&capabilities(false)), None);
}

#[test]
fn the_device_list_and_inspection_need_a_configured_device() {
    let phone = Phone::app();
    let list = phone.targets.list_devices(&object(json!({"action": "android-devices"}))).unwrap();
    let expected = json!([{"name": "phone", "serial": "emulator-5584", "adb_server_port": 5043, "reachable": true,
                           "speak_password": false, "sdk": 35}]);
    assert_eq!(list["devices"], expected);
    let unknown = phone.inspect(json!({"device": "tablet"})).unwrap_err();
    assert_eq!(unknown.message(), Some("unknown Android device; configured devices: phone"));
    assert_eq!(
        phone.inspect(json!({"other": 1})).unwrap_err().message(),
        Some("invalid Android inspect request")
    );
}

#[test]
fn a_managed_device_that_sleeps_is_listed_but_never_contacted() {
    let phone = Phone::app();
    let (_guard, folder) = private_folder();
    let managed = json!({"avd": "test", "sdk": SDK, "avd_home": folder.to_str(), "idle_seconds": 120});
    let config = write_config(&folder, json!({"phone": with(device_entry(), json!({"managed": managed}))}));
    let links = |_: &Device| -> Arc<dyn DeviceLink> { panic!("contacted the device") };
    let services = phone.targets.services.clone();
    let targets = AndroidTargets::with_links(Some(config), Clock::monotonic(), services, Box::new(links));
    let (state, text) = if cfg!(target_os = "linux") {
        ("asleep", "managed Android device is asleep; use android wake on the broker host")
    } else {
        ("unsupported", MANAGED_LINUX_ONLY)
    };
    assert_eq!(targets.capabilities()["android_managed_devices"]["phone"]["state"], state);
    let list = targets.list_devices(&Object::new()).unwrap();
    assert_eq!(list["devices"][0]["reachable"], false);
    assert_eq!(list["devices"][0]["power_state"], state);
    let refused = targets.inspect(&object(json!({"device": "phone"}))).unwrap_err();
    assert_eq!(refused.message(), Some(text));
}

#[test]
fn an_app_is_approved_by_its_package_and_current_certificate() {
    let phone = Phone::app();
    let request = object(json!({"android_protocol": 1, "device": "phone"}));
    let app = phone.targets.focused_app(&request).unwrap();
    assert_eq!(app, FocusedApp { package: PACKAGE.into(), signer: signer(), label: "Sign in".into() });
    phone.scene.lock().context["window_title"] = json!(" ");
    assert_eq!(phone.targets.focused_app(&request).unwrap().label, PACKAGE);
    for (change, text) in [
        (json!({"package": CHROME_PACKAGE}), "Chrome pages"),
        (json!({"package": GMS_PACKAGE}), "Google"),
        (json!({"speak_password": true}), "speak_password"),
    ] {
        phone.scene.lock().context = context(change);
        assert!(phone.targets.focused_app(&request).unwrap_err().message().unwrap().contains(text));
    }
}

#[test]
fn the_address_bar_hides_www_and_shows_unicode_hosts() {
    let matches =
        |bar, host: &str, port| authority_matches(bar, &Origin { secure: true, host: host.into(), port });
    assert!(matches("example.com", "www.example.com", 443));
    assert!(matches("example.com:443", "example.com", 443));
    assert!(!matches("www.example.com", "example.com", 443));
    assert!(!matches("example.com", "wwwexample.com", 443));
    assert!(!matches("example.com", "example.com", 8443));
    assert!(matches("bücher.de", "xn--bcher-kva.de", 443));
    assert!(!matches("bucher.de", "xn--bcher-kva.de", 443));
    assert!(matches("[2001:db8::1]", "2001:db8::1", 443));
    assert!(matches("[2001:db8::1]:8443", "2001:db8::1", 8443));
}

#[test]
fn asset_links_name_the_app_and_its_signer() {
    let site = origin("https://example.com/");
    let allowed = |data: &'static [u8]| {
        asset_link_allows(&site, PACKAGE, &signer(), &move |_: &Origin| Ok(data.to_vec()))
    };
    let file = |package: &str, signer: &str, relation: &str| -> &'static [u8] {
        statements(package, signer, &format!("delegate_permission/common.{relation}")).leak()
    };
    assert!(allowed(file(PACKAGE, &signer(), "get_login_creds")));
    assert!(allowed(file(PACKAGE, &signer().to_lowercase(), "get_login_creds")));
    // App Links let an app open the site's links; they do not share its logins.
    assert!(!allowed(file(PACKAGE, &signer(), "handle_all_urls")));
    assert!(!allowed(file(PACKAGE, &signer(), "use_as_origin")));
    assert!(!allowed(file("com.example.other", &signer(), "get_login_creds")));
    assert!(!allowed(file(PACKAGE, &"CD".repeat(32), "get_login_creds")));
    assert!(!allowed(b"{}"));
    assert!(!allowed(b"[1, {\"relation\": 2}]"));
    assert!(!allowed(b"not json"));
    assert!(!asset_link_allows(&site, PACKAGE, &signer(), &|_: &Origin| Err(io::ErrorKind::TimedOut.into())));
}

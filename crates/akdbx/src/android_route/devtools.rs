//! Pages on a device, read and filled over a DevTools connection.

use super::adb::{Adb, AdbStream};
use super::{AndroidError, Mode, Result, authority_matches, clip, origin_of, refuse};
use crate::json::{self, Object, Value, json};
use crate::site_url::Origin;
use crate::target_error::TargetError;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const CHROME_SOCKET: &str = "chrome_devtools_remote";
const WEBVIEW_SOCKET: &str = "webview_devtools_remote_";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
const DISPOSE_TIMEOUT: Duration = Duration::from_millis(200);
/// The time to attach to all tabs, and to each one.
pub(super) const TAB_ATTACH_BUDGET: Duration = Duration::from_secs(30);
const TAB_CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// A frozen background tab answers no DevTools call, so all tabs are asked at once.
const TAB_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SELECTOR: usize = 4096;
const MAX_PAGE_FIELDS: usize = 40;
const MAX_POINTS: usize = 48;

/// Run in a fresh isolated world of the main frame: page scripts cannot change them.
pub(super) const PAGE_STATE: &str = include_str!("../../assets/page_scripts/android_page_state.js");
pub(super) const PAGE_FIELDS: &str = include_str!("../../assets/page_scripts/android_page_fields.js");
/// A pinned page field, held in an isolated world. Before a value moves, the field is emptied and focused, the
/// device helper types a random check string as key events that Android delivers only to the pinned app's windows,
/// and the broker compares the field's text with that string: only the real app can return it, and only if the
/// pinned element had focus. The value is then set on it.
pub(super) const PAGE_FIELD: &str = include_str!("../../assets/page_scripts/android_page_field.js");
/// For reads and structured fields the check must not clear a value, notify a form or submit a short code. This
/// observes the random hardware key sequence on the retained focused node. No expected byte goes to the page, and
/// the listener ends also when the client disappears.
pub(super) const KEY_PROOF: &str = include_str!("../../assets/page_scripts/android_key_proof.js");
pub(super) const QUICK_STATE: &str = "document.visibilityState === 'visible' && document.hasFocus()";

/// One open DevTools session. Dropping it closes the connection.
pub trait PageConnection: Send {
    /// Send one command and return its result object. An error reply, a late reply and a broken connection all
    /// refuse. The parameters can hold a value to fill, so the implementation must overwrite them.
    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> std::result::Result<Object, TargetError>;

    /// Send one command without waiting for its reply, and return its ID.
    fn post(&mut self, method: &str, params: Value, session: &str) -> std::result::Result<u64, TargetError>;

    /// The next message, a reply or an event, that arrives before the given time.
    fn receive(&mut self, until: Instant) -> std::result::Result<Object, TargetError>;

    /// The DOM node that a pin object retains (`card_hit_test::retained_node`).
    fn retained_node(&mut self, session: &str, object: &str) -> std::result::Result<i64, TargetError>;

    /// Whether a click at a point reaches the node in the frame (`card_hit_test::hit`).
    fn hit(
        &mut self,
        session: &str,
        point: &Value,
        node: i64,
        frame: &str,
    ) -> std::result::Result<bool, TargetError>;

    fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> std::result::Result<Object, TargetError> {
        self.call_within(method, params, session, CALL_TIMEOUT)
    }
}

/// Makes the WebSocket handshake for a `ws://` URL on a stream whose owner was checked.
pub type Handshake =
    Arc<dyn Fn(&str, AdbStream) -> std::result::Result<Box<dyn PageConnection>, TargetError> + Send + Sync>;

/// The pin scripts of the browser routes, which the structured fields of a Chrome page use too.
#[derive(Clone, Debug)]
pub struct PageScripts {
    /// The card and identity fields' script.
    pub element: String,
    /// The one-time code field's script, and its arguments after the four texts.
    pub code: String,
    pub code_arguments: Vec<Value>,
    /// The read pin's script, and the check of its selector.
    pub read: String,
    pub is_read_selector: fn(&str) -> bool,
}

/// The name of Chrome's DevTools socket or of a web view's.
pub(super) fn is_devtools_socket(name: &str) -> bool {
    name == CHROME_SOCKET || is_webview_socket(name)
}

pub(super) fn is_webview_socket(name: &str) -> bool {
    name.strip_prefix(WEBVIEW_SOCKET)
        .is_some_and(|id| (1..=10).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_digit()))
}

/// Connect to a DevTools socket of the device.
///
/// An attached device gets a loopback port that exists only until the connection opens; the open connection
/// outlives it. A managed device's stream goes through its private adb socket, without a port.
pub(super) fn connect(adb: &Adb, socket: &str, handshake: &Handshake) -> Result<Box<dyn PageConnection>> {
    struct Forward<'a>(&'a Adb, u16);
    impl Drop for Forward<'_> {
        fn drop(&mut self) {
            self.0.remove_forward(self.1);
        }
    }
    if !is_devtools_socket(socket) {
        return refuse("invalid DevTools socket name");
    }
    if adb.device().managed.is_some() {
        // The handshake needs a host and a path. No TCP connection is made.
        let stream = adb.open_device_socket(socket, CONNECT_TIMEOUT)?;
        return Ok(handshake("ws://127.0.0.1/devtools/browser", stream)?);
    }
    let forward = Forward(adb, adb.forward_devtools(socket)?);
    let stream = AdbStream::Tcp(adb.connect_loopback(forward.1, CONNECT_TIMEOUT)?);
    stream.set_timeout(CONNECT_TIMEOUT)?;
    Ok(handshake(&format!("ws://127.0.0.1:{}/devtools/browser", forward.1), stream)?)
}

fn text<'a>(object: &'a Object, key: &str) -> Result<&'a str> {
    object.get(key).and_then(Value::as_str).ok_or(AndroidError::Failed)
}

/// The value of a script result, also of one that threw.
fn value(result: &mut Object) -> Option<Value> {
    result.get_mut("result")?.as_object_mut()?.remove("value")
}

/// A page that said, in a world of its own, that it is visible and focused.
#[derive(Clone, Debug)]
pub(super) struct Page {
    pub id: String,
    pub url: String,
    pub frame: String,
    pub session: String,
    pub world: Value,
    pub secure: bool,
}

/// The sessions whose page says that it is visible and focused.
fn answering_shown(
    connection: &mut dyn PageConnection,
    sessions: &[(String, String, String)],
) -> Result<Vec<usize>> {
    let mut waiting = Vec::new();
    for (index, (session, ..)) in sessions.iter().enumerate() {
        let probe = json!({"expression": QUICK_STATE, "returnByValue": true});
        waiting.push((connection.post("Runtime.evaluate", probe, session)?, index));
    }
    let until = Instant::now() + TAB_PROBE_TIMEOUT;
    let mut shown = Vec::new();
    while !waiting.is_empty() && Instant::now() < until {
        let Ok(message) = connection.receive(until) else { break };
        let id = message.get("id").and_then(Value::as_u64);
        let Some(place) = waiting.iter().position(|item| Some(item.0) == id) else { continue };
        let (_, index) = waiting.remove(place);
        let answer = message.get("result").and_then(|result| result.get("result")?.get("value"));
        if answer == Some(&json!(true)) {
            shown.push(index);
        }
    }
    Ok(shown)
}

/// Every visible, focused page on this connection; with an address bar, only pages of the host that it shows.
///
/// The caller looks for HTTPS and counts the pages. All sockets of a scan share one `until`.
pub(super) fn shown_pages(
    connection: &mut dyn PageConnection,
    address_bar: Option<&str>,
    until: Instant,
) -> Result<Vec<Page>> {
    const TOO_MANY: &str = "too many tabs on this site to find the focused one; close some and try again";
    let targets = connection.call("Target.getTargets", json!({}), None)?;
    let targets = targets.get("targetInfos").and_then(Value::as_array).ok_or(AndroidError::Failed)?;
    let mut sessions = Vec::new();
    for target in targets.iter().filter(|target| target["type"] == "page") {
        let (Some(id), Some(url)) = (target["targetId"].as_str(), target["url"].as_str()) else { continue };
        // Chrome freezes background tabs, and a frozen tab answers no DevTools call.
        let listed = |bar| origin_of(url).is_some_and(|origin| authority_matches(bar, &origin));
        if !address_bar.is_none_or(listed) {
            continue;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return refuse(TOO_MANY);
        }
        let attach = json!({"targetId": id, "flatten": true});
        let attached =
            connection.call_within("Target.attachToTarget", attach, None, left.min(TAB_CALL_TIMEOUT));
        if let Ok(attached) = attached
            && let Ok(session) = text(&attached, "sessionId")
        {
            sessions.push((session.to_owned(), id.to_owned(), url.to_owned()));
        }
    }
    if Instant::now() >= until {
        return refuse(TOO_MANY);
    }
    let mut pages = Vec::new();
    for index in answering_shown(connection, &sessions)? {
        let (session, id, url) = &sessions[index];
        // The page's own answer only picked candidates; this isolated world decides.
        if let Ok(Some(page)) = isolated_page(connection, session, id, url) {
            pages.push(page);
        }
    }
    Ok(pages)
}

fn isolated_page(
    connection: &mut dyn PageConnection,
    session: &str,
    id: &str,
    url: &str,
) -> Result<Option<Page>> {
    let tree = connection.call("Page.getFrameTree", json!({}), Some(session))?;
    let frame =
        tree.get("frameTree").and_then(|tree| tree["frame"]["id"].as_str()).ok_or(AndroidError::Failed)?;
    let world = json!({"frameId": frame, "worldName": "akdbx-android-v1"});
    let mut created = connection.call("Page.createIsolatedWorld", world, Some(session))?;
    let world = created.remove("executionContextId").ok_or(AndroidError::Failed)?;
    let probe = json!({"expression": PAGE_STATE, "contextId": world, "returnByValue": true});
    let state = value(&mut connection.call("Runtime.evaluate", probe, Some(session))?).unwrap_or_default();
    let shown = state["shown"] == true && state["url"] == url;
    Ok(shown.then(|| Page {
        id: id.to_owned(),
        url: url.to_owned(),
        frame: frame.to_owned(),
        session: session.to_owned(),
        world,
        secure: state["secure"] == true,
    }))
}

/// The one visible, focused Chrome tab. Its host must match the address bar.
pub(super) fn chrome_page(
    connection: &mut dyn PageConnection,
    address_bar: Option<&str>,
    attach_budget: Duration,
) -> Result<(Page, Origin)> {
    let mut shown = shown_pages(connection, address_bar, Instant::now() + attach_budget)?;
    let (Some(page), true) = (shown.pop(), shown.is_empty()) else {
        return refuse("no single visible, focused page; bring the page to the front and try again");
    };
    let origin = origin_of(&page.url).filter(|_| page.secure).ok_or("page is not HTTPS")?;
    if !address_bar.is_none_or(|bar| authority_matches(bar, &origin)) {
        return refuse("Chrome's address bar does not show the focused tab's site; try again");
    }
    Ok((page, origin))
}

/// The page's fields, read in its isolated world.
pub(super) fn read_page_fields(connection: &mut dyn PageConnection, page: &Page) -> Result<Vec<Value>> {
    let script = json!({"expression": PAGE_FIELDS, "contextId": page.world, "returnByValue": true});
    let mut result = connection.call("Runtime.evaluate", script, Some(&page.session))?;
    let Some(Value::Array(fields)) = value(&mut result) else {
        return refuse("could not read the page fields");
    };
    Ok(fields.iter().take(MAX_PAGE_FIELDS).filter_map(Value::as_object).map(clean_field).collect())
}

/// Only the expected facts of a field, each of its expected type.
fn clean_field(item: &Object) -> Value {
    let text = |key: &str| item.get(key).and_then(Value::as_str);
    let selector = text("selector").filter(|selector| selector.chars().count() <= 1000);
    let mut field = Object::new();
    field.insert("field".into(), json!(selector));
    field.insert("kind".into(), json!("page"));
    for key in ["type", "id", "name", "autocomplete", "placeholder", "label"] {
        field.insert(key.into(), json!(text(key).map(clip)));
    }
    for key in ["focused", "has_value", "disabled"] {
        field.insert(key.into(), json!(item.get(key) == Some(&json!(true))));
    }
    Value::Object(field)
}

/// The CSS selectors of a pin request, in fill order.
pub(super) fn selectors(request: &Object, mode: Mode) -> Result<Vec<&str>> {
    let keys: &[&str] = if mode == Mode::Login { &["username_field", "field"] } else { &["field"] };
    let selector = |key: &&str| {
        let text = request.get(*key).and_then(Value::as_str);
        text.filter(|text| !text.is_empty() && text.chars().count() <= MAX_SELECTOR)
            .ok_or_else(|| "page fields are CSS selectors from android inspect".into())
    };
    keys.iter().map(selector).collect()
}

/// The expression that calls a script with JSON values.
fn invocation(script: &str, arguments: &[Value]) -> String {
    format!("{script}({})", arguments.iter().map(json::spaced).collect::<Vec<_>>().join(","))
}

/// The expression that makes a pin object for one field.
fn pin_expression(
    scripts: &PageScripts,
    mode: Mode,
    kind: &str,
    selector: &str,
    url: &str,
    purpose: Option<&str>,
) -> Result<String> {
    let guard = match mode {
        Mode::Read => {
            if !(scripts.is_read_selector)(selector) {
                return refuse("unsupported read selector");
            }
            let origin = origin_of(url).ok_or(AndroidError::Failed)?.to_string();
            invocation(&format!("({})", scripts.read), &[json!(selector), json!(url), json!(origin)])
        }
        Mode::Sms => {
            let mut arguments = vec![json!(selector), json!("one-time-code"), json!(url), json!(url)];
            arguments.extend(scripts.code_arguments.iter().cloned());
            invocation(&format!("({})", scripts.code), &arguments)
        }
        Mode::Card | Mode::Identity => {
            let identity = json!(mode == Mode::Identity);
            let arguments = [json!(selector), json!(purpose), json!(url), json!(url), json!(false), identity];
            invocation(&format!("({})", scripts.element), &arguments)
        }
        _ => return Ok(invocation(PAGE_FIELD, &[json!(selector), json!(url), json!(kind)])),
    };
    let [selector, mode, url] = [selector, mode.name(), url].map(|text| json::spaced(&json!(text)));
    Ok(format!("{KEY_PROOF}({guard},document.querySelector({selector}),{mode},{url})"))
}

/// A page pin's connection and its pin objects, in fill order. Dropping it ends the objects and the connection.
pub(super) struct PageFields {
    connection: Box<dyn PageConnection>,
    session: String,
    objects: Vec<String>,
    /// The frame and DOM node of a field that needs a hit test.
    place: Option<(String, i64)>,
}

impl PageFields {
    /// Hold the fields of a page. The first one must have the focus.
    pub fn pin(
        connection: Box<dyn PageConnection>,
        scripts: &PageScripts,
        page: &Page,
        mode: Mode,
        selectors: &[&str],
        purpose: Option<&str>,
    ) -> Result<Self> {
        let kinds: &[&str] = match mode {
            Mode::Login => &["username", "password"],
            Mode::Totp => &["code"],
            _ => &[mode.name()],
        };
        let mut fields =
            PageFields { connection, session: page.session.clone(), objects: Vec::new(), place: None };
        for (selector, kind) in selectors.iter().zip(kinds) {
            let expression = pin_expression(scripts, mode, kind, selector, &page.url, purpose)?;
            let script = json!({"expression": expression, "contextId": page.world});
            let result = fields.connection.call("Runtime.evaluate", script, Some(&page.session))?;
            let object = result.get("result").ok_or(AndroidError::Failed)?;
            let id = object["objectId"].as_str();
            let Some(id) =
                id.filter(|_| !result.contains_key("exceptionDetails") && object["type"] == "object")
            else {
                let input = if *kind == "password" { "password" } else { "text" };
                return refuse(format!(
                    "page {kind} field refused: it must be unique for its selector, visible and enabled, and a \
                     {input} input"
                ));
            };
            fields.objects.push(id.to_owned());
        }
        // The caller tapped the first field: the pin is for the field that the person sees in use.
        if fields.call(0, "function() { return this.focused; }", &[])? != Some(json!(true)) {
            return refuse("tap the field first: the pinned field must be the focused one");
        }
        if !mode.signs_in() {
            let node = fields.connection.retained_node(&fields.session, &fields.objects[0])?;
            fields.place = Some((page.frame.clone(), node));
            fields.check_exposed()?;
        }
        Ok(fields)
    }

    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Call a function on a pin object and return its value; `None` when it gave none.
    pub fn call(&mut self, index: usize, function: &str, arguments: &[Value]) -> Result<Option<Value>> {
        self.call_within(index, function, arguments, CALL_TIMEOUT)
    }

    fn call_within(
        &mut self,
        index: usize,
        function: &str,
        arguments: &[Value],
        timeout: Duration,
    ) -> Result<Option<Value>> {
        let object = self.objects.get(index).ok_or(AndroidError::Failed)?;
        // An argument can be a value to fill, so it is copied only once: into the request, which the connection wipes.
        let argument =
            |value: &Value| Value::Object(Object::from_iter([("value".to_owned(), value.clone())]));
        let mut call = json!({"objectId": object, "functionDeclaration": function, "returnByValue": true});
        call["arguments"] = Value::Array(arguments.iter().map(argument).collect());
        let mut result =
            self.connection.call_within("Runtime.callFunctionOn", call, Some(&self.session), timeout)?;
        if result.contains_key("exceptionDetails") {
            return refuse(AndroidError::Failed);
        }
        Ok(value(&mut result))
    }

    /// The renderer's clock, in milliseconds.
    pub fn renderer_time(&mut self) -> Result<f64> {
        let script = json!({"expression": "performance.now()", "returnByValue": true});
        let mut result = self.connection.call("Runtime.evaluate", script, Some(&self.session))?;
        value(&mut result).and_then(|time| time.as_f64()).ok_or(AndroidError::Failed)
    }

    /// Refuse when the page can see the proof keys before the pin object does.
    ///
    /// A window capture handler that the page registered can run before the listener of the isolated world. This
    /// looks at the page's main world after that listener started; a later handler of the page runs behind it.
    pub fn check_proof_listeners(&mut self) -> Result<()> {
        let session = Some(self.session.as_str());
        let script = json!({"expression": "this", "silent": true});
        let window = self.connection.call("Runtime.evaluate", script, session)?;
        let window = window.get("result").and_then(|result| result["objectId"].as_str());
        let object = json!(window.ok_or(AndroidError::Failed)?);
        let query = json!({"objectId": object, "depth": 1});
        let listeners = self.connection.call("DOMDebugger.getEventListeners", query, session);
        let checked = listeners.map_err(AndroidError::from).and_then(|found| {
            let listeners = found.get("listeners").and_then(Value::as_array).ok_or(AndroidError::Failed)?;
            for event in listeners {
                let (Some(capture), Some(kind)) = (event["useCapture"].as_bool(), event["type"].as_str())
                else {
                    return refuse(AndroidError::Failed);
                };
                if capture && matches!(kind, "keydown" | "keyup") {
                    return refuse("the page handles proof keys before the focused field");
                }
            }
            Ok(())
        });
        self.connection.call("Runtime.releaseObject", json!({"objectId": object}), session)?;
        checked
    }

    /// Refuse when another node covers a point of the pinned field.
    pub fn check_exposed(&mut self) -> Result<()> {
        const COVERED: &str = "the pinned field is covered or no longer visible";
        let points = self.call(0, "function() { return this.points(); }", &[])?;
        let (Some(Value::Array(points)), Some((frame, node))) = (points, &self.place) else {
            return refuse(COVERED);
        };
        if !(1..=MAX_POINTS).contains(&points.len()) {
            return refuse(COVERED);
        }
        for point in &points {
            if !self.connection.hit(&self.session, point, *node, frame)? {
                return refuse(COVERED);
            }
        }
        Ok(())
    }
}

impl Drop for PageFields {
    fn drop(&mut self) {
        for index in 0..self.objects.len() {
            let dispose = "function() { this.dispose(); }";
            if self.call_within(index, dispose, &[], DISPOSE_TIMEOUT).is_err() {
                break;
            }
        }
    }
}

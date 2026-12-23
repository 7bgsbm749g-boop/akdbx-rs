use super::*;
use crate::browser_code::BrowserCodes;
use crate::browser_identity::{self, BrowserIdentities};
use crate::browser_password::fake::{DevTools, Direct, PATH, SharedTab, TOP, tab, write_private};
use crate::browser_password::pins::MAX_PINS;
use crate::testing::private_folder;
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const NUMBER: &str = "4111111111111111";
const ANCESTORS: &str = include_str!("../../assets/page_scripts/drawing_ancestors.js");
const SHOP: &str = "https://www.merchant.test/pay";
const PROCESSOR: &str = "https://js.stripe.com";

type Reply = Option<Value>;

/// A tab whose one field passes every check. `change` can replace a reply.
fn page(mut change: impl FnMut(&str, &Value) -> Reply + Send + 'static) -> SharedTab {
    tab(move |method, params| {
        if let Some(reply) = change(method, params) {
            return Some(reply);
        }
        let function = params["functionDeclaration"].as_str().unwrap_or_default();
        Some(match method {
            "DOM.getNodeForLocation" => json!({"backendNodeId": 1, "frameId": "frame"}),
            "Runtime.callFunctionOn" if function == ANCESTORS => json!({"result": {"objectId": "list"}}),
            "Runtime.callFunctionOn" if function == FILL => json!({"result": {"value": "filled"}}),
            "Runtime.callFunctionOn" if params["returnByValue"] == true => {
                json!({"result": {"value": {"x": 10, "y": 10, "rootX": 10, "rootY": 10}}})
            }
            "Runtime.callFunctionOn" => json!({"result": {"objectId": "node"}}),
            "Runtime.getProperties" => json!({"result": [
                {"name": "0", "value": {"objectId": "a0"}}, {"name": "1", "value": {"objectId": "a1"}},
                {"name": "length", "value": {"value": 2}}]}),
            "DOM.describeNode" if params["objectId"] == "a1" => {
                json!({"node": {"backendNodeId": 3, "shadowRoots": [{"shadowRootType": "user-agent"}]}})
            }
            "DOM.describeNode" => json!({"node": {"backendNodeId": 1}}),
            _ => return None,
        })
    })
}

fn plain() -> SharedTab {
    page(|_, _| None)
}

/// A connection that counts when it closes.
struct Closing(Direct, Arc<AtomicUsize>);

impl Cdp for Closing {
    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<Object> {
        self.0.call_within(method, params, session, timeout)
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.1.fetch_add(1, Ordering::SeqCst);
    }
}

struct Bench<K: FieldKind> {
    fields: BrowserFields<K>,
    tab: SharedTab,
    opened: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    time: Arc<AtomicU64>,
}

impl<K: FieldKind> Bench<K> {
    fn new(tab: SharedTab) -> Self {
        let [opened, closed] = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
        let time = Arc::new(AtomicU64::new(100));
        let (page, open, close, read) = (tab.clone(), opened.clone(), closed.clone(), time.clone());
        let connector: Connector = Box::new(move |_| {
            open.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Closing(Direct(page.clone()), close.clone())) as Box<dyn Cdp>)
        });
        let clock = Clock::new(move || read.load(Ordering::SeqCst) as f64);
        let profile = Some(Profile::Folder("/synthetic".into()));
        let fields = BrowserFields::with_connector(profile, None, clock, connector);
        Bench { fields, tab, opened, closed, time }
    }

    fn pin(&self, request: &Object, approved: &[&str]) -> std::result::Result<Value, PinError> {
        let approved: Vec<String> = approved.iter().map(|&origin| origin.to_owned()).collect();
        self.fields.pin(request, PinContext { approved: &|| approved.clone(), passed: None })
    }

    fn fill(&self, pinned: &Value, value: &str, field: &str) -> Value {
        let pin = self.fields.take(pinned["target"].as_str().unwrap()).unwrap();
        self.fields.fill(pin, &filling(value, field))
    }

    fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    fn closed(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }

    /// How often the browser got a method.
    fn count(&self, method: &str) -> usize {
        self.tab.lock().methods.iter().filter(|name| *name == method).count()
    }
}

fn filling<'a>(value: &'a str, field: &'a str) -> Fill<'a> {
    Fill { value, field, ready: &|| true, deadline: None, notify_page: false, approved: &Vec::new }
}

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn with(request: &Object, changes: Value) -> Object {
    let mut request = request.clone();
    request.extend(object(changes));
    request
}

fn without(request: &Object, key: &str) -> Object {
    let mut request = request.clone();
    request.shift_remove(key).unwrap();
    request
}

fn card_request() -> Object {
    object(json!({"action": "pin-card-target", "card_protocol": 1, "page_id": "page", "frame_id": "frame",
                  "top_url": TOP, "frame_url": TOP, "selector": "#number", "field": "cc-number"}))
}

fn identity_request(field: &str) -> Object {
    let request = without(&card_request(), "card_protocol");
    with(&request, json!({"action": "pin-identity-target", "identity_protocol": 1, "field": field}))
}

fn code_request() -> Object {
    let request = without(&card_request(), "card_protocol");
    with(&request, json!({"action": "pin-code-target", "code_protocol": 1, "field": "one-time-code"}))
}

fn unavailable() -> std::result::Result<Value, PinError> {
    Err(PinError::Target(REFUSED))
}

fn named(reason: &'static str) -> std::result::Result<Value, PinError> {
    Err(PinError::Target(TargetError::Refused(reason)))
}

// ----- the profile and its connection

#[test]
fn a_port_file_has_exactly_a_port_and_the_browsers_own_path() {
    for text in [
        "80\nhttp://evil.test",
        "0\n/devtools/browser/id",
        "65536\n/devtools/browser/id",
        "12\n/devtools/page/id",
        "12\n/devtools/browser/id\nextra",
        "12\n/devtools/browser/id\n\n",
        "12\n/devtools/browser/",
        "12\n/devtools/browser/a/b",
        "１２\n/devtools/browser/id",
        "+12\n/devtools/browser/id",
        "12",
        "",
    ] {
        assert_eq!(parse_port_file(text), None, "{text:?}");
    }
    assert_eq!(parse_port_file(&format!("12\n/devtools/browser/{}", "a".repeat(81))), None);
    for text in ["1234\n/devtools/browser/a-B9", "1234\r\n/devtools/browser/a-B9\n"] {
        assert_eq!(parse_port_file(text).unwrap().to_string(), "ws://127.0.0.1:1234/devtools/browser/a-B9");
    }
}

#[test]
fn a_profile_or_port_file_that_another_user_can_change_refuses() {
    let (_keep, folder) = private_folder();
    let profile = folder.join("profile");
    std::fs::create_dir(&profile).unwrap();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    mode(&profile, 0o700);
    let active = profile.join("DevToolsActivePort");
    let read = || browser_endpoint(&profile, &[]);
    assert!(read().is_err());
    let source = folder.join("source");
    write_private(&source, "1234\n/devtools/browser/synthetic-id");
    symlink(&source, &active).unwrap();
    assert!(read().is_err());
    std::fs::remove_file(&active).unwrap();
    std::fs::copy(&source, &active).unwrap();
    assert_eq!(read().unwrap().to_string(), "ws://127.0.0.1:1234/devtools/browser/synthetic-id");
    for wrong in [0o666, 0o620, 0o602] {
        mode(&active, wrong);
        assert!(read().is_err(), "{wrong:o}");
    }
    mode(&active, 0o600);
    // A second name of the file could be in a folder of another user.
    let second = folder.join("second");
    std::fs::hard_link(&active, &second).unwrap();
    assert!(read().is_err());
    std::fs::remove_file(&second).unwrap();
    assert!(read().is_ok());
    for wrong in [0o777, 0o750, 0o705] {
        mode(&profile, wrong);
        assert!(read().is_err(), "{wrong:o}");
    }
    mode(&profile, 0o700);
    mode(&folder, 0o777);
    assert!(read().is_err());
    mode(&folder, 0o700);
    let link = folder.join("link");
    symlink(&profile, &link).unwrap();
    assert!(browser_endpoint(&link, &[]).is_err());
    std::fs::write(&active, format!("1234\n/devtools/browser/id{}", "\n".repeat(300))).unwrap();
    assert!(read().is_err());
}

#[test]
fn a_fill_goes_through_a_real_loopback_connection() {
    let (_keep, folder) = private_folder();
    let tab = plain();
    let browser = DevTools::for_tab(&tab);
    browser.publish(&folder);
    let cards = BrowserCards::new(Some(Profile::Folder(folder)), None, Clock::monotonic());
    let context = PinContext { approved: &Vec::new, passed: None };
    let pinned = cards.pin(&card_request(), context).unwrap();
    assert_eq!((cards.pinned(), &pinned["card_delivery"]), (1, &json!(DELIVERY)));
    let pin = cards.take(pinned["target"].as_str().unwrap()).unwrap();
    let answer = cards.fill(pin, &filling(NUMBER, "cc-number"));
    assert_eq!(answer, json!({"ok": true, "filled": "cc-number", "card_delivery": DELIVERY}));
    assert_eq!(*browser.accepted.lock(), 1);
}

#[test]
fn a_redirect_is_never_followed() {
    let other = DevTools::new(|_| {});
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (sent, port) = (seen.clone(), other.port);
    let browser = DevTools::new(move |mut connection| {
        let mut data = vec![0; 4096];
        let size = connection.read(&mut data).unwrap();
        sent.lock().extend_from_slice(&data[..size]);
        let place = format!("ws://127.0.0.1:{port}/devtools/browser/other");
        let answer = format!("HTTP/1.1 302 Found\r\nLocation: {place}\r\nContent-Length: 0\r\n\r\n");
        let _ = connection.write_all(answer.as_bytes());
    });
    let (_keep, folder) = private_folder();
    browser.publish(&folder);
    assert_eq!(connect(&Profile::Folder(folder)).err(), Some(REFUSED));
    assert!(seen.lock().starts_with(format!("GET {PATH} ").as_bytes()));
    assert_eq!(*other.accepted.lock(), 0);
}

// ----- requests

#[test]
fn a_wrong_request_never_reaches_the_browser() {
    let bench = Bench::<CardFields>::new(plain());
    let good = card_request();
    for changes in [
        json!({"card_protocol": true}),
        json!({"card_protocol": 2}),
        json!({"extra": 1}),
        json!({"field": "password"}),
        json!({"field": "tel"}),
        json!({"field": null}),
        json!({"selector": ""}),
        json!({"selector": "x".repeat(4097)}),
        json!({"page_id": 7}),
        json!({"frame_url": 1}),
        json!({"address_processor": true}),
        json!({"phone_digit": 1, "of_last": 4}),
        json!({"allow_autocomplete_off": true}),
        json!({"field_purpose": "cc-csc"}),
        json!({"field_purpose": "cc-number", "allow_autocomplete_off": 1}),
        json!({"processor": "synthetic", "processor_protocol": 1}),
    ] {
        assert_eq!(bench.pin(&with(&good, changes.clone()), &[]), unavailable(), "{changes}");
    }
    for key in good.keys() {
        assert_eq!(bench.pin(&without(&good, key), &[]), unavailable(), "{key}");
    }
    for key in ["top_url", "frame_url"] {
        let plain = json!({key: "http://example.com/login"});
        assert_eq!(bench.pin(&with(&good, plain), &[]), named("page-insecure"));
    }
    // A frame of an origin that is no processor refuses by its name.
    let frame = json!({"frame_url": "https://evil.test/card"});
    let refused = bench.pin(&with(&good, frame), &["https://pay.processor.test"]);
    assert_eq!(refused, named("frame-not-processor"));
    assert_eq!((bench.opened(), bench.fields.pinned()), (0, 0));
}

#[test]
fn a_listed_processor_has_one_exact_origin() {
    let bench = Bench::<CardFields>::new(plain());
    let url = "https://www.computop-paygate.com/payssl.aspx";
    let request = |frame: String| {
        let purpose = json!({"frame_url": frame, "top_url": SHOP, "field_purpose": "cc-number",
                             "allow_autocomplete_off": true});
        with(&card_request(), purpose)
    };
    for frame in [
        url.replace("https:", "http:"),
        url.replace("www.", ""),
        url.replace(".com/", ".com.evil.test/"),
        url.replace("www.", "test."),
        url.replace("https://", "https://user@"),
        url.replace(".com/", ".com:444/"),
    ] {
        assert!(bench.pin(&request(frame.clone()), &[]).is_err(), "{frame}");
        assert_eq!(bench.opened(), 0, "{frame}");
    }
    assert!(bench.pin(&request(format!("{url}?any=page")), &[]).is_err());
    assert_eq!(bench.opened(), 1);
}

#[test]
fn a_purpose_goes_to_the_pin_script_only_with_the_same_field() {
    let scripts = Arc::new(Mutex::new(Vec::new()));
    let seen = scripts.clone();
    let tab = page(move |method, params| {
        if method == "Runtime.evaluate" {
            seen.lock().push(params["expression"].as_str().unwrap().to_owned());
        }
        None
    });
    let cards = Bench::<CardFields>::new(tab);
    cards.pin(&card_request(), &[]).unwrap();
    let purpose = json!({"field_purpose": "cc-number", "allow_autocomplete_off": true});
    cards.pin(&with(&card_request(), purpose), &[]).unwrap();
    let mut seen = std::mem::take(&mut *scripts.lock());
    let place = format!("(\"#number\",\"cc-number\",\"{TOP}\",\"{TOP}\"");
    let normal = |text: &str| text.replace(", ", ",");
    let last = normal(&seen.pop().unwrap());
    assert!(last.contains(&PIN_SCRIPT.replace(", ", ",")));
    assert!(last.contains(&format!("{place},false,false,\"cc-number\",true)")),);
    assert!(normal(&seen.pop().unwrap()).contains(&format!("{place})")));
}

#[test]
fn identity_and_code_requests_have_their_own_rules() {
    let identities = Bench::<browser_identity::IdentityFields>::new(plain());
    for (request, field, boxes) in [
        (identity_request("name"), "name", None),
        (identity_request("bday-day"), "bday-day", None),
        (identity_request("tel-national"), "tel-national", None),
        (with(&identity_request("tel"), json!({"field_purpose": "tel"})), "tel", None),
        (with(&identity_request("tel"), json!({"phone_digit": 2, "of_last": 4})), "tel", Some(4)),
    ] {
        let pinned = identities.pin(&request, &[]).unwrap();
        assert_eq!((&pinned["field"], &pinned["expires_in"]), (&json!(field), &json!(30)));
        assert_eq!(pinned["identity_delivery"], browser_identity::DELIVERY);
        let pin = identities.fields.take(pinned["target"].as_str().unwrap()).unwrap();
        assert_eq!((pin.field(), pin.digit_boxes(), pin.slot()), (field, boxes, None));
    }
    let opened = identities.opened();
    for request in [
        with(&identity_request("tel-national"), json!({"field_purpose": "tel-national"})),
        with(&identity_request("tel"), json!({"field_purpose": "email"})),
        with(&identity_request("tel"), json!({"phone_digit": 5, "of_last": 4})),
        with(&identity_request("tel"), json!({"phone_digit": 1})),
        with(&identity_request("email"), json!({"phone_digit": 1, "of_last": 4})),
        with(&identity_request("tel"), json!({"identity_protocol": true})),
        identity_request("cc-number"),
        identity_request("one-time-code"),
    ] {
        assert_eq!(identities.pin(&request, &[]), unavailable(), "{request:?}");
    }
    assert_eq!(identities.opened(), opened);
    let codes = Bench::<crate::browser_code::CodeFields>::new(plain());
    let pinned = codes.pin(&code_request(), &[]).unwrap();
    assert_eq!(pinned["code_delivery"], crate::browser_code::DELIVERY);
    let filled = codes.fill(&pinned, "050471", "one-time-code");
    assert_eq!(
        filled,
        json!({"ok": true, "filled": "one-time-code",
                              "code_delivery": crate::browser_code::DELIVERY})
    );
    let purpose = json!({"field_purpose": "one-time-code"});
    assert_eq!(codes.pin(&with(&code_request(), purpose), &[]), unavailable());
    // A code never goes to a payment processor.
    let frame = json!({"frame_url": format!("{PROCESSOR}/x"), "top_url": SHOP});
    assert!(codes.pin(&with(&code_request(), frame), &[PROCESSOR]).is_err());
    assert_eq!(codes.opened(), 1);
}

// ----- pins

#[test]
fn a_refused_pin_has_its_reason_and_closes_the_connection() {
    let test = |change: fn(&str, &Value) -> Reply| {
        let bench = Bench::<CardFields>::new(page(change));
        let answer = bench.pin(&card_request(), &[]);
        assert_eq!((bench.opened(), bench.closed(), bench.fields.pinned()), (1, 1, 0));
        answer
    };
    assert_eq!(
        test(|method, _| (method == "Target.getTargetInfo")
            .then(|| json!({"targetInfo": {"type": "page", "url": SHOP}}))),
        named("page-changed")
    );
    assert_eq!(
        test(|method, _| (method == "Target.getTargetInfo")
            .then(|| json!({"targetInfo": {"type": "iframe", "url": TOP}}))),
        unavailable()
    );
    assert_eq!(
        test(|method, _| (method == "Page.getFrameTree")
            .then(|| json!({"frameTree": {"frame": {"id": "other", "url": TOP}}}))),
        named("frame-changed")
    );
    assert_eq!(
        test(|method, params| (method == "Runtime.evaluate").then(|| {
            if params["returnByValue"] == true {
                json!({"result": {"value": ["not a reason", "token-missing", "field-hidden"]}})
            } else {
                json!({"result": {"type": "object", "subtype": "null"}})
            }
        })),
        named("token-missing")
    );
    // A page script that threw gives no diagnosis.
    assert_eq!(
        test(|method, params| (method == "Runtime.evaluate").then(|| {
            assert_ne!(params["returnByValue"], true);
            json!({"result": {"type": "object", "subtype": "null"}, "exceptionDetails": {}})
        })),
        unavailable()
    );
    // The node of the click is another one.
    assert_eq!(
        test(|method, _| (method == "DOM.getNodeForLocation")
            .then(|| json!({"backendNodeId": 99, "frameId": "frame"}))),
        unavailable()
    );
    assert_eq!(
        test(|method, _| (method == "DOM.describeNode").then(|| {
            json!({"node": {"backendNodeId": 1, "shadowRoots": [{"shadowRootType": "closed"}]}})
        })),
        named("field-shadow")
    );
    assert_eq!(test(|method, _| (method == "Target.attachToTarget").then(|| json!("error"))), unavailable());
}

#[test]
fn a_pin_works_once_and_ends_at_its_time() {
    let bench = Bench::<CardFields>::new(plain());
    let first = bench.pin(&card_request(), &[]).unwrap();
    assert_eq!(bench.fill(&first, NUMBER, "cc-number")["ok"], true);
    assert!(bench.fields.take(first["target"].as_str().unwrap()).is_err());
    assert_eq!(bench.closed(), 1);
    let old = bench.pin(&card_request(), &[]).unwrap();
    bench.time.fetch_add(20, Ordering::SeqCst);
    let new = bench.pin(&card_request(), &[]).unwrap();
    bench.time.fetch_add(10, Ordering::SeqCst);
    bench.fields.prune();
    assert_eq!((bench.closed(), bench.fields.pinned()), (2, 1));
    assert!(bench.fields.take(old["target"].as_str().unwrap()).is_err());
    // A lock ends the pins, and later ones work; after `close`, none does.
    bench.fields.clear();
    assert!(bench.fields.take(new["target"].as_str().unwrap()).is_err());
    assert_eq!((bench.closed(), bench.fields.pinned()), (3, 0));
    let pins: Vec<_> = (0..MAX_PINS).map(|_| bench.pin(&card_request(), &[]).unwrap()).collect();
    let opened = bench.opened();
    assert_eq!(bench.pin(&card_request(), &[]), unavailable());
    assert_eq!(bench.opened(), opened);
    bench.fields.close();
    assert_eq!(bench.closed(), 3 + pins.len());
    assert_eq!(bench.pin(&card_request(), &[]), unavailable());
    assert_eq!(bench.opened(), opened);
}

#[test]
fn a_browser_that_is_not_configured_gets_no_pin() {
    let cards = BrowserCards::new(None, None, Clock::monotonic());
    let context = PinContext { approved: &Vec::new, passed: None };
    assert_eq!(cards.pin(&card_request(), context), unavailable());
    assert!(!cards.configured());
    assert_eq!(cards.capabilities()["card_browser_configured"], false);
    assert_eq!(BrowserIdentities::new(None, None, Clock::monotonic()).capabilities()["identity_protocol"], 1);
    let codes = BrowserCodes::new(None, None, Clock::monotonic());
    assert_eq!((codes.kind(), codes.configured()), (CheckoutKind::Code, false));
}

// ----- fills

fn filled(change: impl FnMut(&str, &Value) -> Reply + Send + 'static) -> (Value, Bench<CardFields>) {
    let started = Arc::new(Mutex::new(false));
    let (now, mut change) = (started.clone(), change);
    let bench =
        Bench::new(page(move |method, params| if *now.lock() { change(method, params) } else { None }));
    let pinned = bench.pin(&card_request(), &[]).unwrap();
    bench.tab.lock().methods.clear();
    *started.lock() = true;
    let answer = bench.fill(&pinned, NUMBER, "cc-number");
    assert_eq!((bench.closed(), bench.fields.pinned()), (1, 0));
    assert!(!answer.to_string().contains(NUMBER));
    (answer, bench)
}

fn is_write(params: &Value) -> bool {
    params["functionDeclaration"] == FILL
}

#[test]
fn a_fill_that_fails_tells_whether_the_page_can_have_the_value() {
    let not_started = failure(false, "card");
    let uncertain = failure(true, "card");
    assert_eq!(not_started["delivery"], "not-started");
    assert_eq!(uncertain["delivery"], "uncertain");
    for stage in ["Page.getFrameTree", "DOM.getNodeForLocation", "Runtime.getProperties"] {
        let (answer, _) = filled(move |method, _| (method == stage).then(|| json!("error")));
        assert_eq!(answer, not_started, "{stage}");
    }
    let (answer, _) = filled(|_, params| is_write(params).then(|| json!("error")));
    assert_eq!(answer, uncertain);
    for (receipt, expected) in [
        (json!("refused"), &not_started),
        (json!("uncertain"), &uncertain),
        (json!("other"), &uncertain),
        (json!(true), &uncertain),
        (json!(null), &uncertain),
    ] {
        let reply = json!({"result": {"value": receipt}});
        let (answer, _) = filled(move |_, params| is_write(params).then(|| reply.clone()));
        assert_eq!(answer, *expected, "{receipt}");
    }
}

#[test]
fn a_cover_blocks_the_write_or_makes_it_uncertain() {
    for after_write in [false, true] {
        let mut hits = 0;
        let (answer, bench) = filled(move |method, _| {
            hits += usize::from(method == "DOM.getNodeForLocation");
            (method == "DOM.getNodeForLocation" && (!after_write || hits > 1))
                .then(|| json!({"backendNodeId": 99, "frameId": "frame"}))
        });
        assert_eq!(answer, failure(after_write, "card"));
        assert_eq!(bench.count("DOM.getNodeForLocation"), 1 + usize::from(after_write));
    }
}

#[test]
fn a_closed_shadow_root_or_an_unfinished_check_refuses_before_the_hit_test() {
    let changes: [fn(&str, &Value) -> Reply; 4] = [
        |method, params| {
            (method == "DOM.describeNode" && params["objectId"] == "a1")
                .then(|| json!({"node": {"shadowRoots": [{"shadowRootType": "closed"}]}}))
        },
        |_, params| {
            (params["functionDeclaration"] == ANCESTORS).then(|| json!({"result": {"subtype": "null"}}))
        },
        |_, params| (params["functionDeclaration"] == ANCESTORS).then(|| json!({"result": {"value": null}})),
        |method, _| {
            (method == "Runtime.getProperties").then(|| json!({"result": [], "exceptionDetails": {}}))
        },
    ];
    for change in changes {
        let (answer, bench) = filled(change);
        assert_eq!(answer, failure(false, "card"));
        assert_eq!(bench.count("DOM.getNodeForLocation"), 0);
        assert_eq!(bench.count("Runtime.releaseObjectGroup"), 1);
    }
    let (answer, bench) = filled(|method, _| {
        (method == "DOM.describeNode").then(|| json!({"node": {"shadowRoots": [{"shadowRootType": "open"}]}}))
    });
    assert_eq!(answer["ok"], true);
    // Two elements, before and after the write.
    assert_eq!(bench.count("DOM.describeNode"), 4);
}

#[test]
fn a_fill_needs_its_field_its_caller_and_its_time() {
    let bench = Bench::<CardFields>::new(plain());
    let take = || {
        let pinned = bench.pin(&card_request(), &[]).unwrap();
        bench.fields.take(pinned["target"].as_str().unwrap()).unwrap()
    };
    let refused = |pin, fill: &Fill<'_>| {
        let methods = bench.tab.lock().methods.len();
        assert_eq!(bench.fields.fill(pin, fill), failure(false, "card"));
        assert_eq!(bench.tab.lock().methods.len(), methods);
    };
    refused(take(), &filling(NUMBER, "cc-csc"));
    refused(take(), &Fill { ready: &|| false, ..filling(NUMBER, "cc-number") });
    let pin = take();
    bench.time.fetch_add(30, Ordering::SeqCst);
    refused(pin, &filling(NUMBER, "cc-number"));
    // The caller goes away during the checks.
    let calls = AtomicUsize::new(0);
    let ready = || calls.fetch_add(1, Ordering::SeqCst) == 0;
    let answer = bench.fields.fill(take(), &Fill { ready: &ready, ..filling(NUMBER, "cc-number") });
    assert_eq!((answer, calls.load(Ordering::SeqCst)), (failure(false, "card"), 2));
}

#[test]
fn the_page_gets_the_value_with_the_latest_time_of_its_start() {
    let arguments = Arc::new(Mutex::new(Vec::new()));
    let seen = arguments.clone();
    let bench = Bench::<CardFields>::new(page(move |_, params| {
        if is_write(params) {
            assert_eq!((&params["awaitPromise"], &params["silent"]), (&json!(true), &json!(true)));
            seen.lock().push(params["arguments"].clone());
        }
        None
    }));
    let start = bench.fields.clock.now();
    for (deadline, notify_page) in
        [(None, false), (Some(start + 7.5), true), (Some(start + 900.0), false), (Some(1.0), false)]
    {
        let pinned = bench.pin(&card_request(), &[]).unwrap();
        let pin = bench.fields.take(pinned["target"].as_str().unwrap()).unwrap();
        bench.fields.fill(pin, &Fill { deadline, notify_page, ..filling(NUMBER, "cc-number") });
    }
    let expected = [(4000.0, false), (7500.0, true), (30000.0, false), (0.0, false)]
        .map(|(age, notify)| json!([{"value": NUMBER}, {"value": age}, {"value": notify}]));
    assert_eq!(*arguments.lock(), expected);
}

/// A shop page with a processor's frame in the tab's process.
fn shop_page() -> SharedTab {
    page(|method, params| {
        let card = json!({"id": "frame", "url": format!("{PROCESSOR}/card"), "parentId": "top"});
        let top = json!({"id": "top", "url": SHOP});
        Some(match method {
            "Target.getTargetInfo" => json!({"targetInfo": {"type": "page", "url": SHOP}}),
            "Page.getFrameTree" => json!({"frameTree": {"frame": top, "childFrames": [{"frame": card}]}}),
            "DOM.getFrameOwner" => json!({"backendNodeId": 7}),
            "DOM.resolveNode" => json!({"object": {"objectId": "owner"}}),
            "Runtime.callFunctionOn" if params["functionDeclaration"] == *card_processor::GUARD => {
                json!({"result": {"type": "object", "objectId": "guard"}})
            }
            _ => return None,
        })
    })
}

#[test]
fn a_fill_in_a_processor_frame_needs_the_users_choice_still() {
    let own = "https://pay.processor.test";
    let request = |url: &str| with(&card_request(), json!({"top_url": SHOP, "frame_url": url}));
    let bench = Bench::<CardFields>::new(shop_page());
    let pinned = bench.pin(&request(&format!("{PROCESSOR}/card")), &[]).unwrap();
    assert_eq!(bench.fill(&pinned, NUMBER, "cc-number")["ok"], true);
    // A listed processor needs no choice; another origin does, at the pin and at the fill.
    let tab = page({
        let inner = shop_page();
        move |method, params| {
            let reply = (inner.lock().answer)(method, params)?;
            Some(serde_json::from_str(&reply.to_string().replace(PROCESSOR, own)).unwrap())
        }
    });
    let bench = Bench::<CardFields>::new(tab);
    let request = request(&format!("{own}/card"));
    assert!(bench.pin(&request, &[]).is_err());
    assert_eq!(bench.opened(), 0);
    for (approved, works) in [(vec![own.to_owned()], true), (Vec::new(), false)] {
        let pinned = bench.pin(&request, &[own]).unwrap();
        let pin = bench.fields.take(pinned["target"].as_str().unwrap()).unwrap();
        bench.tab.lock().methods.clear();
        let fill = Fill { approved: &|| approved.clone(), ..filling(NUMBER, "cc-number") };
        assert_eq!(bench.fields.fill(pin, &fill)["ok"], works);
        assert_eq!(bench.tab.lock().methods.is_empty(), !works);
    }
}

#[test]
fn a_debug_text_has_no_page_and_no_token() {
    let bench = Bench::<CardFields>::new(plain());
    let pinned = bench.pin(&card_request(), &[]).unwrap();
    let token = pinned["target"].as_str().unwrap();
    let shown = format!("{:?}", bench.fields);
    let pin = bench.fields.take(token).unwrap();
    let shown = format!("{shown}{pin:?}{:?}", filling(NUMBER, "cc-number"));
    assert!(shown.contains("cc-number"));
    for hidden in [token, TOP, NUMBER, "#number"] {
        assert!(!shown.contains(hidden), "{shown}");
    }
}

#[test]
fn a_refused_pin_is_answered_by_its_reason_or_the_fixed_text() {
    let known = pin_failure(TargetError::Refused("token-off"), CheckoutKind::Card);
    assert_eq!((&known["ok"], &known["delivery"]), (&json!(false), &json!("not-started")));
    assert!(known.to_string().contains("token-off"), "{known}");
    assert_eq!(
        pin_failure(REFUSED, CheckoutKind::Identity)["error"],
        "identity fill not started: target unavailable, changed or unsupported; pin again"
    );
}

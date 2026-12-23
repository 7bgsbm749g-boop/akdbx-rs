use std::cell::{Cell, RefCell};
use std::io::{self, Cursor, Read, Write};
use std::sync::Arc;

use akdbx_kdbx::{Cipher, Kdf, NewEntry, Vault};

use super::*;
use crate::broker::{EntryRef, OpenVault};
use crate::clock::Clock;
use crate::entries::CAPTURED_FIELDS;

const IP: &str = "192.0.2.1";
const KEY: &str = "4abc4abc4abc4abc4abc4abc4abc4abc";
const USER: &str = "SyntheticLogin";
const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ApiResponse xmlns="http://api.namecheap.com/xml.response" Status="OK">
<Errors/><RequestedCommand>namecheap.domains.getList</RequestedCommand>
<CommandResponse Type="namecheap.domains.getList">
<DomainGetListResult><Domain Name="synthetic.invalid"/></DomainGetListResult>
<Paging><TotalItems>1</TotalItems></Paging></CommandResponse></ApiResponse>"#;

struct Unused;

impl Extension for Unused {
    fn pin_namecheap(&self, _: &Object) -> Result<Value, PinError> {
        Err(PinError::Other)
    }

    fn namecheap_controls(&self, _: &Object) -> Option<Value> {
        None
    }
}

fn object(value: Value) -> Object {
    value.as_object().expect("an object").clone()
}

/// A broker with one login, and the request for its number of domains.
fn login(url: &str, change: impl FnOnce(&mut Vault, akdbx_kdbx::Entry)) -> (Arc<Broker>, Object) {
    let mut vault =
        Vault::create(Some("master"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).expect("a vault");
    let root = vault.root_group().expect("a root group");
    let fields = NewEntry {
        title: "Example",
        username: USER,
        password: "synthetic",
        url: Some(url),
        notes: None,
        otp: None,
    };
    let entry = vault.add_entry(root, fields);
    entry.set_field(&mut vault, FIELD, KEY, Some(true));
    entry.set_field(&mut vault, OWNER, USER, Some(true));
    entry.set_field(&mut vault, CAPTURED_FIELDS, FIELD, Some(false));
    change(&mut vault, entry);
    let broker = Broker::new(
        Some(OpenVault { vault: vault.into(), store: None }),
        0,
        Clock::monotonic(),
        Clock::wall(),
    );
    let open = broker.vault().expect("the open vault");
    let handle = broker.new_handle(EntryRef { open, entry });
    let request = json!({"action": "namecheap-domains", "handle": handle, "client_ip": IP});
    (broker, object(request))
}

/// A connection whose server has sent its reply.
struct Server(Vec<u8>, Cursor<Vec<u8>>);

impl Read for Server {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.1.read(buffer)
    }
}

impl Write for Server {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn reply(status: &str, body: &str) -> Option<u64> {
    let text = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    exchange(Server(Vec::new(), Cursor::new(text.into_bytes())), "")
}

#[test]
fn a_login_gets_its_number_of_domains_once() {
    let (broker, request) = login(DASHBOARD, |_, _| {});
    let forms = RefCell::new(Vec::new());
    let call = |_: ClientConfig, form: &str| {
        forms.borrow_mut().push(form.to_owned());
        reply("200 OK", XML)
    };
    assert_eq!(domains_answer(&broker, &request, &|| true, &call), json!({"ok": true, "total": 1}));
    let refused = json!({"ok": false, "error": "Namecheap request refused or unavailable"});
    assert_eq!(domains_answer(&broker, &request, &|| true, &call), refused);
    let form = "ApiUser=SyntheticLogin&ApiKey=4abc4abc4abc4abc4abc4abc4abc4abc&UserName=SyntheticLogin\
                &Command=namecheap.domains.getList&ClientIp=192.0.2.1&PageSize=10";
    assert_eq!(*forms.borrow(), [form]);
}

#[test]
fn a_wrong_login_or_request_sends_nothing() {
    let nothing = |_: &mut Vault, _: akdbx_kdbx::Entry| {};
    let same = |_: &mut Object| {};
    let check = |(broker, mut request): (Arc<Broker>, Object), change: &dyn Fn(&mut Object), ready: bool| {
        change(&mut request);
        let called = Cell::new(false);
        let call = |_: ClientConfig, _: &str| {
            called.set(true);
            Some(1)
        };
        assert_eq!(domains_answer(&broker, &request, &|| ready, &call)["ok"], false);
        assert!(!called.get());
    };
    check(login("https://ap.www.namecheap.com.invalid/", nothing), &same, true);
    check(login(DASHBOARD, |vault, entry| entry.set_field(vault, OWNER, "another", Some(true))), &same, true);
    check(login(DASHBOARD, |vault, entry| entry.set_field(vault, OWNER, USER, Some(false))), &same, true);
    check(login(DASHBOARD, |vault, entry| entry.set_field(vault, FIELD, KEY, Some(false))), &same, true);
    check(
        login(DASHBOARD, |vault, entry| entry.set_field(vault, FIELD, "not-a-key", Some(true))),
        &same,
        true,
    );
    check(
        login(DASHBOARD, |vault, entry| {
            entry.remove_field(vault, CAPTURED_FIELDS);
        }),
        &same,
        true,
    );
    for ip in ["192.0.2.1&Command=extra", "192.0.2.01", "::1", ""] {
        let change = |request: &mut Object| drop(request.insert("client_ip".to_owned(), json!(ip)));
        check(login(DASHBOARD, nothing), &change, true);
    }
    let extra = |request: &mut Object| drop(request.insert("command".to_owned(), json!("extra")));
    check(login(DASHBOARD, nothing), &extra, true);
    check(login(DASHBOARD, nothing), &same, false);
}

#[test]
fn an_unclear_outcome_has_one_answer() {
    let (broker, request) = login(DASHBOARD, |_, _| {});
    let answer = domains_answer(&broker, &request, &|| true, &|_, _| None);
    let uncertain = json!({"ok": false, "error": "Namecheap request unconfirmed", "delivery": "uncertain"});
    assert_eq!(answer, uncertain);
    for (status, body) in [
        ("302 Found", XML.to_owned()),
        ("500 Error", KEY.to_owned()),
        ("200 OK", String::new()),
        ("200 OK", "invalid".to_owned()),
        ("200 OK", XML.replace("\"OK\"", "\"ERROR\"")),
        ("200 OK", XML.replace("getList", "other")),
        ("200 OK", XML.to_owned() + &" ".repeat(reply::MAX_BODY)),
        ("200 OK", XML.replace("<Errors/>", "<Errors><Error>private</Error></Errors>")),
        ("200 OK", XML.replace("<ApiResponse", "<!DOCTYPE test><ApiResponse")),
        ("200 OK", XML.replace("xml.response", "other")),
        ("200 OK", XML.replace("<TotalItems>1<", "<TotalItems>1234567890<")),
        ("200 OK", XML.replace("<TotalItems>", "<TotalItems>1</TotalItems><TotalItems>")),
    ] {
        assert_eq!(reply(status, &body), None, "{status} {}", &body[..body.len().min(80)]);
    }
    assert_eq!(reply("200 OK", &XML.replace("xmlns=", "xmlns:x='y' xmlns=")), Some(1));
}

#[test]
fn a_reply_can_come_in_chunks() {
    let (first, rest) = XML.split_at(100);
    let text = format!(
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n{first}\r\n{:x}\r\n\
         {rest}\r\n0\r\n\r\n",
        rest.len()
    );
    let send = |text: &str| exchange(Server(Vec::new(), Cursor::new(text.as_bytes().to_vec())), "");
    assert_eq!(send(&text), Some(1));
    assert_eq!(send(&text[..text.len() - 40]), None);
}

/// The answer from a local server with a certificate for `name`, that `roots` trust when `trusted`.
#[expect(deprecated, reason = "the program has no other provider")]
fn secured_reply(name: &str, trusted: bool) -> (Option<u64>, bool) {
    let key = rcgen::generate_simple_self_signed([name.to_owned()]).expect("a certificate");
    let certificate = key.cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    if trusted {
        roots.add(certificate.clone()).expect("a root");
    }
    let secret = rustls_pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], secret.into())
        .expect("a server");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let address = listener.local_addr().expect("its address");
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a client");
        let connection = rustls::ServerConnection::new(std::sync::Arc::new(config)).expect("a connection");
        let mut stream = rustls::StreamOwned::new(connection, stream);
        let mut request = [0; 32];
        let read = stream.read_exact(&mut request).is_ok();
        // No length and no TLS close: the end of the connection ends the reply.
        let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\n\r\n{XML}").as_bytes());
        let _ = stream.flush();
        read && request.starts_with(b"POST /xml.response HTTP/1.1\r\n")
    });
    let stream = std::net::TcpStream::connect(address).expect("a stream");
    let total = reply::secured(reply::tls_with(roots).expect("a client"), stream, "x");
    (total, server.join().expect("the server"))
}

#[test]
fn the_form_goes_only_to_the_proven_server() {
    assert_eq!(secured_reply("api.namecheap.com", true), (Some(1), true));
    assert_eq!(secured_reply("api.namecheap.com", false), (None, false));
    assert_eq!(secured_reply("api.example.com", true), (None, false));
}

/// An extension with fixed answers that counts the layout checks.
struct Page {
    pin: Result<Value, PinError>,
    controls: Option<Value>,
    checks: Cell<usize>,
}

impl Extension for Page {
    fn pin_namecheap(&self, _: &Object) -> Result<Value, PinError> {
        self.pin.clone()
    }

    fn namecheap_controls(&self, _: &Object) -> Option<Value> {
        self.checks.set(self.checks.get() + 1);
        self.controls.clone()
    }
}

fn page_command(pin: bool) -> Command {
    Command::Page {
        page_id: "12345678.1".to_owned(),
        frame_id: "A".repeat(32),
        top_url: DASHBOARD.to_owned(),
        client_ip: (!pin).then(|| IP.to_owned()),
    }
}

const RECEIPT: PinReceipt = PinReceipt { delivery: "extension-dom-v1", seconds: 30 };

fn print(command: &Command, answer: Value) -> (Value, i32) {
    let refusals = [json!({"ok": false, "error": "refused"})];
    let (line, code) = run(command, &refusals, RECEIPT, |_| Some(answer));
    (serde_json::from_str(&line).expect("JSON"), code)
}

#[test]
fn only_fixed_diagnoses_reach_the_caller() {
    let broker = Broker::new(None, 0, Clock::monotonic(), Clock::wall());
    for (pin, reason) in [
        (true, "key-ambiguous"),
        (true, "page-reload"),
        (true, "key-field-layout"),
        (false, "ip-layout"),
        (false, "ip-controls-obscured"),
    ] {
        let other = if pin { "ip-layout" } else { "key-ambiguous" };
        for (data, shown) in [
            (json!({"reason": reason}), reason),
            (json!({"reason": KEY}), "page-unavailable"),
            (json!({"reason": reason, "extra": KEY}), "page-unavailable"),
            (json!({"reason": other}), "page-unavailable"),
            (json!({"reason": [KEY]}), "page-unavailable"),
        ] {
            let page =
                Page { pin: Err(PinError::Refused), controls: Some(data.clone()), checks: Cell::new(0) };
            let command = page_command(pin);
            let answer = dispatch(&broker, &page, &command.request(), &|| true);
            assert_eq!(answer, json!({"ok": false, "reason": shown}));
            assert_eq!(print(&command, answer.clone()), (answer, 1));
            let mut raw = data;
            raw["ok"] = json!(false);
            let (line, code) = print(&command, raw);
            assert!(code == 1 && !line.to_string().contains(KEY));
            assert_eq!(line.get("reason").is_some(), shown == reason);
        }
    }
}

#[test]
fn only_a_failed_match_starts_a_layout_check() {
    let broker = Broker::new(None, 0, Clock::monotonic(), Clock::wall());
    let page = |pin| Page { pin, controls: Some(json!({"reason": "key-layout"})), checks: Cell::new(0) };
    let good = page_command(true).request();
    let send = |page: &Page, request: &Object| dispatch(&broker, page, request, &|| true);
    let unavailable = json!({"ok": false, "reason": "page-unavailable"});
    let broken = page(Err(PinError::Other));
    assert_eq!(send(&broken, &good), unavailable);
    let refused = page(Err(PinError::Refused));
    for (name, value) in [
        ("selector", json!("input")),
        ("top_url", json!(PAGES[3])),
        ("top_url", json!("https://example.com/")),
        ("client_ip", json!(IP)),
        ("pin_key", json!(1)),
    ] {
        let mut request = good.clone();
        request.insert(name.to_owned(), value);
        assert_eq!(send(&refused, &request), unavailable, "{name}");
    }
    assert_eq!(broken.checks.get() + refused.checks.get(), 0);
    assert_eq!(send(&refused, &good)["reason"], "key-layout");
    assert_eq!(send(&page(Err(PinError::PageInactive)), &good)["reason"], "page-inactive");
    let pinned = json!({"ok": true, "target": "t"});
    assert_eq!(send(&page(Ok(pinned.clone())), &good), pinned);
    assert_eq!(dispatch(&broker, &page(Ok(pinned)), &good, &|| false), unavailable);
    let domains = object(json!({"action": "namecheap-domains"}));
    assert_eq!(dispatch(&broker, &Unused, &domains, &|| true)["ok"], false);
}

#[test]
fn an_unexpected_answer_is_withheld() {
    let withheld = |command: &Command, answer: Value| {
        let (line, code) = print(command, answer);
        assert_eq!(code, 1);
        let error = "Namecheap request unconfirmed; check status and fresh handles or page IDs";
        assert_eq!(line, json!({"ok": false, "error": error}));
    };
    let control = json!({"x": 5, "y": 32767, "focused": false});
    let controls = json!({"ok": true, "controls": {"edit": control}, "ip_listed": true, "ip_entered": false});
    assert_eq!(print(&page_command(false), controls.clone()), (controls.clone(), 0));
    for (path, value) in [
        ("/controls/edit/x", json!(-1)),
        ("/controls/edit/x", json!(32768)),
        ("/controls/edit/y", json!(1.0)),
        ("/controls/edit/focused", json!(1)),
        ("/controls", json!({"other": control})),
        ("/ip_listed", json!("yes")),
        ("/ok", json!(1)),
    ] {
        let mut answer = controls.clone();
        *answer.pointer_mut(path).expect("a field") = value;
        withheld(&page_command(false), answer);
    }
    withheld(&page_command(false), json!({"ok": true, "controls": {}, "secret": "unexpected"}));

    let pin = json!({
        "ok": true, "target": "a".repeat(64), "target_delivery": "extension-dom-v1", "expires_in": 30});
    assert_eq!(print(&page_command(true), pin.clone()), (pin.clone(), 0));
    for (name, value) in
        [("target", json!("A".repeat(64))), ("target_delivery", json!("x")), ("expires_in", json!(31))]
    {
        let mut answer = pin.clone();
        answer[name] = value;
        withheld(&page_command(true), answer);
    }

    let domains = Command::Domains { handle: "h".to_owned(), client_ip: IP.to_owned() };
    assert_eq!(print(&domains, json!({"ok": true, "total": 7})), (json!({"ok": true, "total": 7}), 0));
    for total in [json!(-1), json!(1_000_000_000), json!(1.0), json!("1"), json!(true)] {
        withheld(&domains, json!({"ok": true, "total": total}));
    }
    withheld(&domains, json!({"ok": false, "reason": "page-reload"}));
    let refusal = json!({"ok": false, "error": "refused"});
    assert_eq!(print(&domains, refusal.clone()), (refusal, 1));
    assert_eq!(run(&domains, &[], RECEIPT, |_| None).1, 1);
}

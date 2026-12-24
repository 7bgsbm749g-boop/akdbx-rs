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

fn reply(status: &str, body: &str) -> Result<u64, ApiFailure> {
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
    let refused = json!({
        "ok": false, "error": "Namecheap request refused or unavailable", "reason": "api-not-sent"});
    assert_eq!(domains_answer(&broker, &request, &|| true, &call), refused);
    let form = "ApiUser=SyntheticLogin&ApiKey=4abc4abc4abc4abc4abc4abc4abc4abc&UserName=SyntheticLogin\
                &Command=namecheap.domains.getList&ClientIp=192.0.2.1&PageSize=10";
    assert_eq!(*forms.borrow(), [form]);
}

#[test]
fn a_wrong_login_or_request_sends_nothing() {
    let check = |(broker, request): (Arc<Broker>, Object), ready: bool, reason: &str| {
        let called = Cell::new(false);
        let call = |_: ClientConfig, _: &str| {
            called.set(true);
            Ok(1)
        };
        let error = "Namecheap request refused or unavailable";
        let answer = domains_answer(&broker, &request, &|| ready, &call);
        assert_eq!(answer, json!({"ok": false, "error": error, "reason": reason}));
        assert!(!called.get());
    };
    let nothing = |_: &mut Vault, _: akdbx_kdbx::Entry| {};
    check(login("https://ap.www.namecheap.com.invalid/", nothing), true, "api-login");
    for (name, value, protected) in
        [(OWNER, "another", true), (OWNER, USER, false), (FIELD, KEY, false), (FIELD, "not-a-key", true)]
    {
        let changed = login(DASHBOARD, |vault, entry| entry.set_field(vault, name, value, Some(protected)));
        check(changed, true, "api-login");
    }
    let unmarked = login(DASHBOARD, |vault, entry| {
        entry.remove_field(vault, CAPTURED_FIELDS);
    });
    check(unmarked, true, "api-login");
    let asked = |name: &str, value: &str| {
        let (broker, mut request) = login(DASHBOARD, nothing);
        request.insert(name.to_owned(), json!(value));
        (broker, request)
    };
    for ip in ["192.0.2.1&Command=extra", "192.0.2.01", "::1", ""] {
        check(asked("client_ip", ip), true, "api-not-sent");
    }
    check(asked("command", "extra"), true, "api-not-sent");
    check(asked("handle", "unknown"), true, "api-not-sent");
    check(login(DASHBOARD, nothing), false, "api-not-sent");
}

/// A reply with these errors.
fn api_error(status: &str, errors: &str) -> String {
    format!(
        "<ApiResponse Status=\"{status}\" xmlns=\"http://api.namecheap.com/xml.response\">\n  <Errors>{errors}\
         </Errors>\n  <Warnings />\n  <RequestedCommand />\n</ApiResponse>"
    )
}

#[test]
fn a_failure_has_a_fixed_reason_and_at_most_a_number() {
    let format = |body: String| ("200 OK", body, json!({"reason": "api-reply-format"}));
    let error = |status, errors: &str, number: Option<u64>| {
        let failure = ApiFailure { reason: "api-error", number };
        ("200 OK", api_error(status, errors), Value::Object(failure.fields()))
    };
    let command = |body: String| ("200 OK", body, json!({"reason": "api-reply-command"}));
    let total = |body: String| ("200 OK", body, json!({"reason": "api-reply-total"}));
    for (status, body, failure) in [
        ("302 Found", XML.to_owned(), json!({"reason": "api-http-status", "http_status": 302})),
        ("500 Error", KEY.to_owned(), json!({"reason": "api-http-status", "http_status": 500})),
        ("99 Error", KEY.to_owned(), json!({"reason": "api-network"})),
        format(String::new()),
        format("invalid".to_owned()),
        format(XML.to_owned() + &" ".repeat(reply::MAX_BODY)),
        format(XML.replace("<ApiResponse", "<!DOCTYPE test><ApiResponse")),
        format(XML.replace("xml.response", "other")),
        error("ERROR", "<Error Number=\"1010101\">private</Error>", Some(1_010_101)),
        error("ERROR", "<Error Number=\"1\">private</Error><Error Number=\"2\"/>", Some(1)),
        error("OK", "<Error Number=\"1010101\">private</Error>", Some(1_010_101)),
        error("ERROR", &format!("<Error Number=\"{KEY}\"/>"), None),
        error("ERROR", "<Error Number=\"1234567890\"/>", None),
        error("ERROR", "<Error>private</Error>", None),
        error("ERROR", "", None),
        command(XML.replace("getList", "other")),
        command(XML.replace("getList", "getLists")),
        command(XML.replace("Type=\"namecheap.domains.getList\"", "Type=\"namecheap.domains.check\"")),
        command(XML.replace("<RequestedCommand>namecheap.domains.getList</RequestedCommand>", "")),
        total(XML.replace("<TotalItems>1<", "<TotalItems>private<")),
        total(XML.replace("<TotalItems>1<", "<TotalItems>1234567890<")),
        total(XML.replace("<TotalItems>1</TotalItems>", "")),
        total(XML.replace("<TotalItems>", "<TotalItems>1</TotalItems><TotalItems>")),
    ] {
        let found = reply(status, &body).unwrap_err();
        assert_eq!(Value::Object(found.fields()), failure, "{status} {}", &body[..body.len().min(80)]);

        // The broker's answer and the line of the command have the same reason and nothing else of the reply.
        let (broker, request) = login(DASHBOARD, |_, _| {});
        let answer = domains_answer(&broker, &request, &|| true, &|_, _| Err(found));
        let mut expected =
            json!({"ok": false, "error": "Namecheap request unconfirmed", "delivery": "uncertain"});
        let mut shown = json!({"ok": false});
        for (name, value) in failure.as_object().unwrap() {
            expected[name] = value.clone();
            shown[name] = value.clone();
        }
        assert_eq!(answer, expected);
        assert_eq!(print(&domains_command(), answer), (shown, 1));
    }
}

#[test]
fn a_slow_reply_is_a_timeout_and_a_broken_one_a_network_failure() {
    struct Broken(io::ErrorKind);
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }
    impl Write for Broken {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for (kind, reason) in [
        (io::ErrorKind::TimedOut, "api-timeout"),
        (io::ErrorKind::WouldBlock, "api-timeout"),
        (io::ErrorKind::ConnectionReset, "api-network"),
    ] {
        assert_eq!(exchange(Broken(kind), ""), Err(ApiFailure::new(reason)));
    }
}

#[test]
fn the_name_of_the_command_can_have_another_case() {
    for name in ["namecheap.domains.getlist", "NameCheap.Domains.GETLIST"] {
        assert_eq!(reply("200 OK", &XML.replace(COMMAND, name)), Ok(1));
        assert_eq!(reply("200 OK", &XML.replacen(COMMAND, name, 1)), Ok(1));
    }
    assert_eq!(reply("200 OK", &XML.replace("xmlns=", "xmlns:x='y' xmlns=")), Ok(1));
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
    assert_eq!(send(&text), Ok(1));
    assert_eq!(send(&text[..text.len() - 40]), Err(ApiFailure::new("api-network")));
}

/// The answer from a local server with a certificate for `name`, that `roots` trust when `trusted`.
#[expect(deprecated, reason = "the program has no other provider")]
fn secured_reply(name: &str, trusted: bool) -> (Result<u64, ApiFailure>, bool) {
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
    assert_eq!(secured_reply("api.namecheap.com", true), (Ok(1), true));
    assert_eq!(secured_reply("api.namecheap.com", false), (Err(ApiFailure::new("api-network")), false));
    assert_eq!(secured_reply("api.example.com", true), (Err(ApiFailure::new("api-network")), false));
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

fn domains_command() -> Command {
    Command::Domains { handle: "h".to_owned(), client_ip: IP.to_owned() }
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
        (false, "ip-dialog-hidden"),
        (false, "ip-dialog-frame"),
        (false, "ip-dialog-obscured"),
        (false, "ip-overlay-unrecognized"),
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

    let domains = domains_command();
    assert_eq!(print(&domains, json!({"ok": true, "total": 7})), (json!({"ok": true, "total": 7}), 0));
    for total in [json!(-1), json!(1_000_000_000), json!(1.0), json!("1"), json!(true)] {
        withheld(&domains, json!({"ok": true, "total": total}));
    }
    for failure in [
        json!({"reason": "page-reload"}),
        json!({"reason": KEY}),
        json!({"reason": [KEY]}),
        json!({"reason": "api-error", "extra": KEY}),
        json!({"reason": "api-error", "error_number": KEY}),
        json!({"reason": "api-error", "error_number": 1_000_000_000}),
        json!({"reason": "api-error", "error_number": true}),
        json!({"reason": "api-timeout", "error_number": 1}),
        json!({"reason": "api-http-status", "error_number": 1}),
        json!({"reason": "ip-layout"}),
        json!({"error": KEY}),
    ] {
        let mut answer = json!({"ok": false, "error": "x", "delivery": "uncertain"});
        answer.as_object_mut().unwrap().extend(failure.as_object().unwrap().clone());
        withheld(&domains, answer);
    }
    let refusal = json!({"ok": false, "error": "refused"});
    assert_eq!(print(&domains, refusal.clone()), (refusal, 1));
    assert_eq!(run(&domains, &[], RECEIPT, |_| None).1, 1);
}

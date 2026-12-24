//! Serve the private pages of a broker on a synthetic vault, and answer control commands from standard input, one
//! JSON object per line. The broker's clocks move only on request. `tools/pages_interop.py` sends the same
//! requests to this server and to another implementation.

use akdbx::android_attestation::Rules;
use akdbx::broker::{Broker, OpenVault, Settings};
use akdbx::broker_identity::IdentityStore;
use akdbx::broker_name::CodenameStore;
use akdbx::clock::Clock;
use akdbx::extension_route::{ExtensionRoutes, SocketHost};
use akdbx::json::{self, Value, json};
use akdbx::mobile::PhoneRoutes;
use akdbx::persistence::VaultStore;
use akdbx::protocol::receive_message;
use akdbx::web::{AllRoutes, Form, LocalPage, Part, Parts, start_local_unlock_server, start_unlock_server};
use akdbx::writes::App;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn digest(value: &Value) -> [u8; 32] {
    let text = value.as_str().expect("a digest");
    std::array::from_fn(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("hexadecimal digits"))
}

/// The attestation root and the app of the synthetic phones. They stay until the program ends.
fn rules(phones: &Value) -> Rules<'static> {
    let apps = phones["apps"].as_array().expect("a list").iter().map(|app| {
        let package: &str = app[0].as_str().expect("a package").to_owned().leak();
        (package, digest(&app[1]))
    });
    Rules {
        roots: vec![digest(&phones["root"])].leak(),
        apps: Some(apps.collect::<Vec<_>>().leak()),
        need_user: true,
    }
}

/// Attach a browser extension, and return its end of the connection with what the broker says about its pairing.
fn attach(broker: &Arc<Broker>, request: &Value) -> (UnixStream, Value) {
    let (mut own, host) = UnixStream::pair().expect("a connection");
    let host = Box::new(SocketHost::new(host).expect("a connection"));
    let (broker, request) = (broker.clone(), request.as_object().expect("an object").clone());
    std::thread::spawn(move || broker.extension.attach(&broker, host, &request));
    let state = receive_message(&mut own, Some(Instant::now() + Duration::from_secs(20))).expect("a message");
    let part = |key: &str| state.get(key).cloned().unwrap_or_default();
    (own, json!({"paired": part("paired"), "pairing": part("pairing")}))
}

fn open(setup: &Value) -> OpenVault {
    let store = VaultStore::new(Path::new(setup["database"].as_str().expect("a vault"))).expect("a store");
    let keyfile = setup["open_keyfile"].as_str().map(Path::new);
    let vault = store.open(setup["password"].as_str(), keyfile, None).expect("the vault");
    OpenVault { vault: vault.into(), store: Some(Arc::new(store)) }
}

pub fn main() {
    let setup: Value = serde_json::from_str(&std::env::args().nth(1).expect("a JSON object")).expect("JSON");
    let text = |key: &str| setup[key].as_str();
    let database = text("database").expect("a vault");
    let folder = Path::new(text("folder").expect("a folder"));
    let times = Arc::new(Mutex::new((1000.0, setup["wall"].as_f64().expect("a time"))));
    let (first, second) = (times.clone(), times.clone());
    let broker = Broker::start(Settings {
        vault: (setup["open"] == true).then(|| open(&setup)),
        clock: Clock::new(move || first.lock().expect("clock").0),
        wall_clock: Clock::new(move || second.lock().expect("clock").1),
        notification_state: Some(folder.join("state/notifications.json")),
        sms_sources: Some(folder.join("state/sms.json")),
        ..Settings::default()
    })
    .expect("a broker");
    if let Some(submitters) = text("submitters") {
        *broker.writes.submitters.write() = submitters.to_owned().leak();
    }
    *broker.mobile.rules.write() = rules(&setup["attestation"]);
    let base = text("base").expect("an address");
    if let Some(identity) = text("identity") {
        let store = IdentityStore::new(Path::new(identity), "identity.json").expect("a store");
        broker.set_identity(store.announce(base).expect("an identity"));
    }
    let hardware = setup["hardware"] == true;
    let parts = Parts {
        hardware_key: Box::new(move || hardware),
        names: CodenameStore::new(Path::new(text("names").expect("a folder"))),
        routes: Arc::new(AllRoutes(vec![
            Arc::new(ExtensionRoutes::new(broker.clone())),
            Arc::new(PhoneRoutes::new(broker.clone())),
        ])),
        ..Parts::default()
    };
    let keyfile = text("keyfile").map(Into::into);
    let mut stop: Box<dyn FnMut()>;
    let url;
    if let Some(certificate) = text("certificate") {
        let capture = folder.join("run/capture");
        let page = LocalPage {
            public_base_url: base,
            certificate: Some(Path::new(certificate)),
            private_key: text("private_key").map(Path::new),
            local_port: setup["port"].as_i64(),
            capture_socket: Some(&capture),
        };
        let started = start_local_unlock_server(&broker, database.into(), keyfile, page, parts, |_| Ok(()));
        let (mut server, address) = started.expect("a server");
        (stop, url) = (Box::new(move || server.shutdown()), address);
    } else {
        let socket = folder.join("run/pages");
        let started = start_unlock_server(&broker, database.into(), keyfile, &socket, base, parts);
        let (mut server, address) = started.expect("a server");
        (stop, url) = (Box::new(move || server.shutdown()), address);
    }
    // Each stays attached until the end.
    let mut extensions = Vec::new();
    let mut output = std::io::stdout().lock();
    let mut answer = |value: Value| {
        writeln!(output, "{}", json::compact_sorted(&value)).expect("standard output");
        output.flush().expect("standard output");
    };
    answer(json!({"url": url}));
    for line in std::io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let given = |key: &str| call[key].as_str().unwrap_or_default().to_owned();
        answer(match call["do"].as_str().expect("a command") {
            "request" => broker.dispatch(call["request"].as_object().expect("an object"), Some(&|| true)),
            "clock" => {
                let seconds = call["seconds"].as_f64().expect("seconds");
                {
                    let mut times = times.lock().expect("clock");
                    times.0 += seconds;
                    times.1 += seconds;
                }
                // The server also does this twice a second, at its own time.
                let _vault = broker.lock_vault();
                broker.writes.prune(&broker);
                json!({})
            }
            "app" => {
                let app = App { package: given("package"), signer: given("signer"), label: given("label") };
                let _vault = broker.lock_vault();
                let request = call["request"].as_object().expect("an object");
                broker.writes.stage_app(&broker, request, app).unwrap_or_else(|error| error.answer("other"))
            }
            "attach" => {
                let (connection, state) = attach(&broker, &call["request"]);
                extensions.push(connection);
                state
            }
            "forms" => {
                let read = |form: &Value| {
                    let text = |key: &str| form[key].as_str().expect("a text").to_owned();
                    let raw = BASE64.decode(text("raw")).expect("base64");
                    let Ok(form) = Form::read(&text("type"), &raw) else { return json!("malformed") };
                    let show = |part: &Part| match part {
                        Part::Text(text) => json!(["text", BASE64.encode(text.as_bytes())]),
                        Part::File(data) => json!(["file", BASE64.encode(data.as_slice())]),
                    };
                    let values = |name: &str| form.all(name).iter().map(show).collect::<Value>();
                    form.names().map(|name| json!([name, values(name)])).collect()
                };
                call["forms"].as_array().expect("a list").iter().map(read).collect()
            }
            "unlock" => json!(broker.unlock(open(&setup))),
            "lock" => {
                broker.lock();
                json!({})
            }
            "stop" => {
                stop();
                json!({"base": broker.writes.public_base()})
            }
            other => panic!("unknown command {other}"),
        });
    }
}

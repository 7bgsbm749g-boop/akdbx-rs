//! A broker on a synthetic vault that connects to a scripted browser extension. The commands come from standard
//! input, one JSON object per line, and the clocks move only on request. `tools/extension_broker_interop.py` gives
//! another implementation the same commands.

use akdbx::broker::{Broker, OpenVault, Settings};
use akdbx::clock::Clock;
use akdbx::extension_route::SocketHost;
use akdbx::json::{self, Object, Value, json};
use akdbx::persistence::VaultStore;
use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

fn text<'a>(call: &'a Value, key: &str) -> &'a str {
    call[key].as_str().expect("a text")
}

fn object(call: &Value) -> &Object {
    call["request"].as_object().expect("an object")
}

/// Serve the extension that listens on a socket.
fn attach(broker: &Arc<Broker>, call: &Value) {
    let connection = UnixStream::connect(text(call, "socket")).expect("a connection");
    let connection = Box::new(SocketHost::new(connection).expect("a connection"));
    let (broker, request) = (broker.clone(), object(call).clone());
    std::thread::spawn(move || broker.extension.attach(&broker, connection, &request));
}

pub fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [database, password, wall] = &arguments[..] else {
        panic!("usage: extension_broker DATABASE PASSWORD WALL_CLOCK")
    };
    let database = Path::new(database);
    let times = Arc::new(Mutex::new((1000.0, wall.parse::<f64>().expect("a time"))));
    let store = VaultStore::new(database).expect("a store");
    let vault = store.open(Some(password), None, None).expect("a vault");
    let (first, second) = (times.clone(), times.clone());
    let broker = Broker::start(Settings {
        vault: Some(OpenVault { vault: vault.into(), store: Some(Arc::new(store)) }),
        clock: Clock::new(move || first.lock().expect("clock").0),
        wall_clock: Clock::new(move || second.lock().expect("clock").1),
        sms_sources: Some(database.with_extension("sources")),
        ..Settings::default()
    })
    .expect("a broker");
    broker.writes.set_public_base(Some("https://node.example:9443".to_owned()));
    let source = broker.sms.add_source("phone", "shortcut", false).expect("a source");
    let mut output = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = match text(&call, "do") {
            "request" => broker.dispatch(object(&call), None),
            "clock" => {
                let (seconds, mut times) =
                    (call["seconds"].as_f64().expect("seconds"), times.lock().expect("clock"));
                times.0 += seconds;
                times.1 += seconds;
                json!({})
            }
            "attach" => {
                attach(&broker, &call);
                json!({})
            }
            "approve" => json!(broker.extension.approve(&broker, text(&call, "token"))),
            "text" => {
                broker.sms.receive(&source, text(&call, "sender"), text(&call, "text"));
                json!({})
            }
            "lock" => {
                broker.lock();
                json!({})
            }
            name => panic!("no command {name}"),
        };
        writeln!(output, "{}", json::compact(&answer)).and_then(|()| output.flush()).expect("output");
    }
}

//! Answer broker requests from standard input on a synthetic vault, one JSON object per line. The clocks move
//! only on request. `tools/broker_interop.py` gives another implementation the same requests.

use akdbx::broker::{Broker, OpenVault};
use akdbx::clock::Clock;
use akdbx::entries;
use akdbx::json::{self, Value, json, refused};
use akdbx::persistence::VaultStore;
use akdbx::ssh_agent;
use akdbx::writes::{App, Kind};
use akdbx_kdbx::{decode64, encode64};
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

fn text<'a>(call: &'a Value, key: &str) -> &'a str {
    call[key].as_str().unwrap_or_default()
}

fn kind(name: &str) -> Kind {
    [Kind::Password, Kind::Totp, Kind::Card, Kind::Identity, Kind::Url, Kind::Processor, Kind::App]
        .into_iter()
        .find(|kind| kind.name() == name)
        .expect("a kind of page")
}

fn page(broker: &Broker, call: &Value, operation: impl FnOnce(&str) -> Value) -> Value {
    match broker.writes.by_token(broker, text(call, "token"), kind(text(call, "kind"))) {
        Some(write) => operation(&write.handle),
        None => {
            json!({"no_page": broker.writes.page_state(broker, text(call, "token"), kind(text(call, "kind")))})
        }
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [database, password, wall, submitters] = &arguments[..] else {
        panic!("usage: broker_requests DATABASE PASSWORD WALL_CLOCK SUBMITTERS")
    };
    let times = Arc::new(Mutex::new((1000.0, wall.parse::<f64>().expect("a time"))));
    let store = VaultStore::new(Path::new(database)).expect("store");
    let vault = store.open(Some(password), None, None).expect("open");
    let (first, second) = (times.clone(), times.clone());
    let mut broker = Broker::new(
        Some(OpenVault { vault, store: Some(Arc::new(store)) }),
        3600,
        Clock::new(move || first.lock().expect("clock").0),
        Clock::new(move || second.lock().expect("clock").1),
    );
    broker.writes.set_public_base(Some("https://node.example:9443".to_owned()));
    broker.writes.submitters = submitters.clone().leak();
    let mut output = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = match text(&call, "do") {
            "request" => {
                let _vault = broker.lock_vault();
                broker.dispatch(call["request"].as_object().expect("an object"), None)
            }
            "clock" => {
                let mut times = times.lock().expect("clock");
                times.0 += call["seconds"].as_f64().expect("seconds");
                times.1 += call["seconds"].as_f64().expect("seconds");
                json!({})
            }
            "app" => {
                let app = App {
                    package: text(&call, "package").to_owned(),
                    signer: text(&call, "signer").to_owned(),
                    label: text(&call, "label").to_owned(),
                };
                let staged =
                    broker.writes.stage_app(&broker, call["request"].as_object().expect("an object"), app);
                staged.unwrap_or_else(|error| error.answer("other"))
            }
            "submit" => page(&broker, &call, |handle| {
                broker.writes.submit(
                    &broker,
                    handle,
                    text(&call, "password"),
                    call["confirmation"].as_str(),
                    call["confirmed"].as_bool(),
                    entries::fields(call.get("destination")),
                )
            }),
            "submit-totp" => page(&broker, &call, |handle| {
                broker.writes.submit_totp(&broker, handle, text(&call, "setup"), call["confirmed"] == true)
            }),
            "approve" if call["kind"] == "url" => {
                page(&broker, &call, |handle| broker.writes.approve_cross_site_url(&broker, handle))
            }
            "approve" if call["kind"] == "processor" => page(&broker, &call, |handle| {
                broker.writes.approve_processor(&broker, handle, call["send"] == true)
            }),
            "agent" => {
                let message = decode64(text(&call, "message")).expect("Base64");
                json!({"reply": encode64(&ssh_agent::answer(&broker, &message))})
            }
            "approve" => page(&broker, &call, |handle| broker.writes.approve_app(&broker, handle)),
            "decline" => {
                page(&broker, &call, |handle| json!(broker.writes.decline_approval(&broker, handle)))
            }
            _ => refused("unknown call"),
        };
        writeln!(output, "{}", json::compact(&answer)).and_then(|()| output.flush()).expect("output");
    }
}

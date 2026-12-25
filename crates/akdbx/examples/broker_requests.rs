//! Answer broker requests from standard input on a synthetic vault, one JSON object per line. The clocks move
//! only on request. `tools/broker_interop.py` gives another implementation the same requests.

use akdbx::broker::{Broker, OpenVault};
use akdbx::cards::{self, Card, Delivery, Pin, PinRefusal, Targets};
use akdbx::clock::Clock;
use akdbx::entries;
use akdbx::failure::Failure;
use akdbx::identities::{self, Values};
use akdbx::json::{self, Object, Value, json, refused};
use akdbx::persistence::VaultStore;
use akdbx::writes::{App, Kind};
use akdbx::{reasons, ssh_agent};
use akdbx_kdbx::{decode64, encode64};
use chrono::Datelike;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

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

/// Routes without a browser: a target is the JSON text of its pin, and a fill answers with what it got.
struct EchoTargets;

struct EchoPin(Object);

impl Targets for EchoTargets {
    fn pin(&self, _broker: &Broker, request: &Object) -> Result<Value, PinRefusal> {
        match request.get("selector").and_then(Value::as_str) {
            Some("slot") => Err(PinRefusal::Slot("browser slot invalid".to_owned())),
            Some("field") => Ok(json!({"ok": true, "target": "t"})),
            _ => Err(PinRefusal::Check(request.get("selector").and_then(reasons::code))),
        }
    }

    fn consume(&self, _broker: &Broker, target: Option<&Value>) -> Option<Box<dyn Pin>> {
        Some(Box::new(EchoPin(serde_json::from_str(target?.as_str()?).ok()?)))
    }
}

impl Pin for EchoPin {
    fn field(&self) -> &str {
        self.0["field"].as_str().unwrap_or_default()
    }

    fn request(&self) -> Option<&Object> {
        self.0.get("request")?.as_object()
    }

    fn fill(&mut self, broker: &Broker, delivery: Delivery) -> Value {
        let left = ((delivery.deadline - broker.clock.now()) * 1000.0).round() / 1000.0;
        json!({"ok": true, "filled": delivery.field, "got": delivery.value, "ready": (delivery.ready)(),
               "left": left, "notify_page": delivery.notify_page})
    }
}

fn secret(value: &Value) -> Zeroizing<String> {
    Zeroizing::new(value.as_str().unwrap_or_default().to_owned())
}

fn card(value: &Value) -> Card {
    let [name, number, month, year, csc] =
        ["name", "number", "month", "year", "csc"].map(|key| secret(&value[key]));
    Card { name, number, month, year, csc }
}

fn check_card(call: &Value) -> Value {
    let (card, now) = (card(&call["card"]), call["now"].as_f64().expect("a time"));
    let today = chrono::DateTime::from_timestamp(now as i64, 0).expect("a time");
    let (brand, errors) = cards::problems(&card, (today.year(), today.month()));
    let shown = |checked: Result<Card, Failure>| match checked {
        Ok(card) => {
            let [name, number, month, year, csc] = card.details();
            json!({"name": name, "number": number, "month": month, "year": year, "csc": csc})
        }
        Err(error) => json!(error.text("other")),
    };
    json!({"brand": brand.map(cards::Brand::name), "errors": errors,
           "new": shown(cards::check_new(&card, now)), "stored": shown(cards::validate(&card))})
}

fn check_phone(call: &Value) -> Value {
    let (value, code) = (text(call, "value"), call["code"].as_str());
    let digits = identities::last_digits(value, call["count"].as_u64().expect("a count") as usize);
    let found =
        [identities::national_number(value, code), identities::international_number(value, code), digits];
    found
        .iter()
        .map(|number| number.as_ref().map(|number| number.as_str()))
        .map(|number| json!(number))
        .collect()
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
    let broker = Broker::new(
        Some(OpenVault { vault: vault.into(), store: Some(Arc::new(store)) }),
        3600,
        Clock::new(move || first.lock().expect("clock").0),
        Clock::new(move || second.lock().expect("clock").1),
    );
    broker.writes.set_public_base(Some("https://node.example:9443".to_owned()));
    broker.cards.targets.set(Arc::new(EchoTargets));
    broker.identities.targets.set(Arc::new(EchoTargets));
    *broker.writes.submitters.write() = submitters.clone().leak();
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
            "submit-card" => page(&broker, &call, |handle| {
                let (title, group) = (&call["destination"]["title"], &call["destination"]["group"]);
                let (card, confirmed) = (card(&call["card"]), call["confirmed"] == true);
                broker.writes.save_card(&broker, handle, &card, confirmed, title.as_str(), group.as_str())
            }),
            "submit-identity" => page(&broker, &call, |handle| {
                let fields = call["values"].as_object().expect("fields");
                let values: Values = fields.iter().map(|(key, value)| (key.clone(), secret(value))).collect();
                let title = call["title"].as_str();
                broker.writes.save_identity(&broker, handle, &values, call["confirmed"] == true, title)
            }),
            "check-card" => check_card(&call),
            "phone" => check_phone(&call),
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

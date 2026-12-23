use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use parking_lot::Mutex;
use tempfile::TempDir;

use super::*;
use crate::random;
use crate::site_access::tests::{
    default_setup, direct, github, no_devtools_residential, old, passed, record, setup, valid,
};
use crate::testing::private_folder;

/// Noon of the day after the date of the test records.
const NOW: f64 = 1_796_126_400.0;

struct Service {
    app: App,
    now: Arc<Mutex<f64>>,
    path: PathBuf,
    _folder: TempDir,
}

fn service_with(limits: Limits) -> Service {
    let (folder, path) = private_folder();
    let path = path.join("db.sqlite3");
    let now = Arc::new(Mutex::new(NOW));
    let shown = Arc::clone(&now);
    let clock = Clock::new(move || *shown.lock());
    let app =
        App::new(Store::open(&path).expect("a store"), RateLimiter::new(limits, Clock::monotonic()), clock);
    Service { app, now, path, _folder: folder }
}

fn service() -> Service {
    service_with(Limits { write_ip: (1000, 3600), ..LIMITS })
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn signed(key: &SigningKey, name: &str, value: Value, time: f64, domain: &[u8]) -> Value {
    let payload = json!({"v": 1, name: value, "nonce": random::hex(16), "submitted_at": time as i64});
    let signature = key.sign(&[domain, schema::canonical_json(&payload).as_bytes()].concat());
    json!({
        "payload": payload,
        "public_key": schema::b64(key.verifying_key().as_bytes()),
        "signature": schema::b64(&signature.to_bytes()),
    })
}

fn submission(seed: u8, record: &Value) -> Value {
    signed(&key(seed), "record", record.clone(), NOW, SIGNATURE_DOMAIN)
}

fn withdrawal(seed: u8, ids: &[&str], time: f64) -> Value {
    signed(&key(seed), "withdraw", json!(ids), time, WITHDRAW_DOMAIN)
}

fn status(outcome: Outcome) -> u16 {
    match outcome {
        Ok(_) => 200,
        Err(Fault::Refused(status, _)) => status,
        Err(Fault::Internal(_)) => 500,
    }
}

impl Service {
    fn submit(&self, seed: u8, record: &Value) -> Value {
        self.app.submit(&submission(seed, &valid(record)), "198.51.100.1").expect("an accepted record")
    }

    fn lookup(&self, site: &str, action: &str, default: &Value) -> Value {
        self.app.site(site, &json!(action), default, &json!(0)).expect("an answer")
    }

    fn withdrawn_copies(&self) -> i64 {
        let db = rusqlite::Connection::open(&self.path).expect("the database");
        db.query_row("SELECT count(*) FROM withdrawn", [], |row| row.get(0)).expect("a count")
    }
}

fn id(record: &Value) -> Value {
    json!(schema::setup_key(&valid(record)["setup"]))
}

fn setup_of<'a>(answer: &'a Value, record: &Value) -> &'a Value {
    let setups = answer["setups"].as_array().expect("setups");
    setups.iter().find(|setup| setup["setup_id"] == id(record)).expect("the setup")
}

#[test]
fn two_installs_confirm_a_setup() {
    let service = service();
    let mut works = no_devtools_residential();
    works["behaviour.navigation"] = json!("home_then_click");
    works["behaviour.slider_drag"] = json!("slow_uneven");
    let (blocked, works) = (record(json!({})), passed(json!({"setup": works})));
    service.submit(1, &blocked);
    assert_eq!(service.submit(1, &works)["added"], true);
    // The same install sending the same record again does not count twice.
    let again = service.submit(1, &works);
    assert_eq!(
        (&again["added"], &again["note"]),
        (&json!(false), &json!("this install already sent the same record"))
    );
    service.submit(2, &works);

    let answer = service.lookup("www.npmjs.com", "sign_up", &default_setup());
    let keys: Vec<&String> = answer.as_object().expect("an object").keys().take(4).collect();
    assert_eq!(keys, ["site", "action", "notice", "recommendation"]);
    let good = setup_of(&answer, &works);
    assert_eq!((&good["verdict"], &good["confirmed"]), (&json!("works"), &json!(true)));
    assert_eq!(good["installs"], json!({"passed": 2, "refused": 0}));
    let refused = setup_of(&answer, &blocked);
    assert_eq!((&refused["confirmed"], &refused["changes_from_default"]), (&json!(false), &json!([])));
    let recommendation = &answer["recommendation"];
    assert_eq!(recommendation["setup_id"], good["setup_id"]);
    assert_eq!(recommendation["behaviours"][0]["navigation"], "home_then_click");
    // The default has unknown fields, so it is only maybe the refused setup.
    assert_eq!(recommendation["default_refused"], json!([]));
    assert_eq!(recommendation["default_maybe_refused"][0]["setup_id"], refused["setup_id"]);
    assert_eq!(recommendation["default_maybe_refused_count"], 1);

    let stats = service.app.stats().expect("counts");
    assert_eq!(
        (&stats["records"], &stats["sites"], &stats["contributors"]),
        (&json!(3), &json!(1), &json!(2))
    );
    let sites = service.app.sites(&json!("datadome"), 200).expect("sites");
    assert_eq!((&sites["sites"][0]["site"], &sites["sites"][0]["passed"]), (&json!("npmjs.com"), &json!(2)));
    // Neither the key nor its hash is public.
    let text = json::compact(&answer);
    assert!(!text.contains(&schema::b64(key(1).verifying_key().as_bytes())));
    let contributor = service.app.store.contributor(key(1).verifying_key().as_bytes()).expect("a name");
    assert!(!text.contains(&contributor));
}

#[test]
fn completed_sign_ins_rank_first() {
    let service = service();
    let other = json!({"browser.major_version": 157});
    let mut incomplete = passed(json!({"action": "sign_in"}));
    incomplete["outcome"]["task_completed"] = json!("no");
    incomplete["outcome"]["task_blocker"] = json!("two_factor_pending");
    service.submit(1, &incomplete);
    let fallback = service.lookup("npmjs.com", "sign_in", &default_setup())["recommendation"].clone();
    assert_eq!((&fallback["task_completed"], &fallback["last_completed_day"]), (&json!(0), &Value::Null));
    assert!(fallback["meaning"].as_str().is_some_and(|text| text.contains("fallback")));
    let completed = passed(json!({"action": "sign_in", "date": "2026-11-29", "setup": other}));
    service.submit(1, &completed);
    // A later refusal makes the setup mixed; the completed sign-in still ranks first.
    service.submit(1, &record(json!({"action": "sign_in", "setup": other})));
    let answer = service.lookup("npmjs.com", "sign_in", &default_setup());
    assert_eq!(answer["recommendation"]["setup_id"], id(&completed));
    assert_eq!(answer["recommendation"]["verdict"], "mixed");
    assert_eq!(answer["recommendation"]["last_completed_day"], "2026-11-29");
}

#[test]
fn a_recent_pass_precedes_a_smaller_change() {
    let service = service();
    let other = json!({"browser.profile": "aged_cleaned"});
    let recent = passed(json!({"date": "2026-11-25", "setup": other}));
    service.submit(1, &recent);
    service.submit(1, &old(passed(json!({"date": "2026-11-20"}))));
    let answer = service.lookup("npmjs.com", "sign_up", &default_setup());
    assert_eq!(answer["recommendation"]["setup_id"], id(&recent));
    service.submit(1, &old(passed(json!({"date": "2026-11-29"}))));
    let answer = service.lookup("npmjs.com", "sign_up", &default_setup());
    assert_eq!(answer["recommendation"]["setup_id"], id(&record(json!({}))));
}

#[test]
fn an_unsafe_setup_is_never_recommended() {
    let service = service();
    let mut flags = default_setup()["browser"]["launch_flags"].clone();
    flags.as_array_mut().expect("flags").push(json!("no_sandbox"));
    let insecure = passed(json!({"setup": {"browser.launch_flags": flags}}));
    // The home IP with DevTools still open skips a layer.
    let home = passed(json!({"setup": {"network.ip_type": "residential"}}));
    service.submit(1, &insecure);
    service.submit(1, &home);
    let answer = service.lookup("npmjs.com", "sign_up", &default_setup());
    assert_eq!(setup_of(&answer, &insecure)["lowers_security"], json!(["no_sandbox"]));
    assert_eq!(setup_of(&answer, &home)["out_of_order"], true);
    assert_eq!(answer["recommendation"]["setup_id"], Value::Null);
    let closed =
        passed(json!({"setup": {"automation.devtools_port": "closed", "automation.cdp_driven": "no"}}));
    let both = passed(json!({"setup": no_devtools_residential()}));
    service.submit(1, &both);
    service.submit(1, &closed);
    let answer = service.lookup("npmjs.com", "sign_up", &default_setup());
    assert_eq!(answer["recommendation"]["setup_id"], id(&closed));
    assert_eq!(answer["recommendation"]["layers"], json!(["no_devtools"]));
}

fn checkout(message: &str, blocker: &str, changes: Value) -> Value {
    let mut item = passed(json!({"site": "example.com", "action": "checkout", "setup": changes}));
    item["check"]["message"] = json!(message);
    item["outcome"]["task_completed"] = json!("no");
    item["outcome"]["task_blocker"] = json!(blocker);
    item
}

#[test]
fn a_refused_payment_is_never_a_working_setup() {
    let service = service();
    service.submit(1, &checkout("none", "akdbx_fill_unsupported", json!({})));
    let declined = checkout("card_declined", "payment_declined", json!({}));
    service.submit(1, &declined);
    let answer = service.lookup("example.com", "checkout", &default_setup());
    let default = setup_of(&answer, &declined);
    assert_eq!((&default["verdict"], &default["payment_refusals"]), (&json!("mixed"), &json!(1)));
    let recommendation = &answer["recommendation"];
    assert_eq!(recommendation["setup_id"], Value::Null);
    assert_eq!(recommendation["default_maybe_refused"][0]["setup_id"], default["setup_id"]);

    let home = checkout("other", "payment_risk_refused", json!({"network.ip_type": "residential"}));
    service.submit(1, &home);
    let mut changes = no_devtools_residential();
    changes["browser.profile"] = json!("aged_cleaned");
    let paid = checkout("none", "none", changes);
    service.submit(1, &paid);
    let answer = service.lookup("example.com", "checkout", &default_setup());
    let refused = setup_of(&answer, &home);
    assert_eq!((&refused["verdict"], &refused["last_pass_day"]), (&json!("refused"), &Value::Null));
    assert_eq!(refused["results"], json!({"challenge_passed": 1}));
    assert_eq!(answer["recommendation"]["setup_id"], id(&paid));
    assert_eq!(answer["recommendation"]["layers"], json!(["reset", "no_devtools", "residential_ip"]));
    let sites = service.app.sites(&Value::Null, 200).expect("sites");
    assert_eq!((&sites["sites"][0]["passed"], &sites["sites"][0]["refused"]), (&json!(2), &json!(2)));
}

#[test]
fn a_pass_through_a_provider_session_is_listed_apart() {
    let service = service();
    let on = |mut item: Value, sign_in: Value| {
        item["site"] = json!("example.com");
        item["action"] = json!("sign_in");
        item["sign_in"] = sign_in;
        item
    };
    let session = github("existing_session");
    service.submit(1, &on(passed(json!({})), session.clone()));
    service.submit(1, &on(record(json!({})), direct()));
    let answer = service.lookup("example.com", "sign_in", &default_setup());
    // One environment, two routes: two setups, never merged.
    assert_eq!(answer["setup_count"], 2);
    let recommendation = &answer["recommendation"];
    assert_eq!(recommendation["setup_id"], Value::Null);
    let passes = &recommendation["provider_session_passes"];
    assert_eq!(
        (passes.as_array().map(Vec::len), &passes[0]["sign_in"]["provider"]),
        (Some(1), &json!("github"))
    );
    assert!(recommendation["meaning"].as_str().is_some_and(|text| text.contains("provider_session_passes")));
    // A fresh sign-in at the provider shows the whole route.
    service.submit(1, &on(passed(json!({})), github("fresh_sign_in")));
    let answer = service.lookup("example.com", "sign_in", &default_setup());
    assert_eq!(answer["recommendation"]["sign_in"]["provider_session"], "fresh_sign_in");
    assert_eq!(answer["recommendation"]["full_sign_in"], true);
}

#[test]
fn a_setup_refused_on_several_routes_is_named_once() {
    let service = service();
    let known = json!({"network.ip_blocked_before": "no"});
    let item = record(json!({"setup": known}));
    service.submit(1, &item);
    service.submit(1, &record(json!({"setup": known, "sign_in": github("existing_session")})));
    service.submit(1, &old(item.clone()));
    let answer = service.lookup("npmjs.com", "sign_up", &setup(&known));
    assert_eq!(answer["setup_count"], 3);
    assert_eq!(answer["recommendation"]["default_refused"], json!([id(&item)]));
    // A partial default never looks equal.
    let partial = json!({"network": {"ip_type": "datacenter"}});
    let answer = service.lookup("npmjs.com", "sign_up", &partial);
    assert_eq!(answer["recommendation"]["default_refused"], json!([]));
}

#[test]
fn a_challenge_that_was_not_tried_is_no_verdict() {
    let service = service();
    let mut shown = record(json!({}));
    shown["check"] = json!({
        "vendors": ["arkose"], "challenge": "puzzle", "message": "none", "stage": "form_submit"});
    shown["outcome"] = json!({
        "result": "challenge_shown", "task_completed": "no", "task_blocker": "stopped_by_task"});
    service.submit(1, &shown);
    let answer = service.lookup("npmjs.com", "sign_up", &default_setup());
    assert_eq!(answer["setups"][0]["verdict"], "untried");
    assert_eq!(answer["recommendation"]["setup_id"], Value::Null);
    let sites = service.app.sites(&Value::Null, 200).expect("sites");
    assert_eq!((&sites["sites"][0]["passed"], &sites["sites"][0]["refused"]), (&json!(0), &json!(0)));
}

#[test]
fn the_answer_stays_small() {
    let service = service();
    for version in 100..130 {
        let changes = json!({"browser.major_version": version, "network.speed": "unknown"});
        service.submit(1, &record(json!({"setup": changes})));
        let attempts = json!({"behaviour.attempts_24h": version - 100, "browser.major_version": 99});
        service.submit(1, &passed(json!({"setup": attempts})));
    }
    let answer = service.lookup("npmjs.com", "sign_up", &json!({"network": {"ip_type": "datacenter"}}));
    assert_eq!((&answer["setup_count"], &answer["attempt_count"]), (&json!(31), &json!(60)));
    assert_eq!(answer["setups"].as_array().map(Vec::len), Some(MAX_SETUPS));
    assert_eq!(answer["setups"][0]["behaviours"][0]["count"], 30);
    let recommendation = &answer["recommendation"];
    assert_eq!(recommendation["default_maybe_refused_count"], 30);
    assert_eq!(recommendation["default_maybe_refused"].as_array().map(Vec::len), Some(MAX_NEAR));
    assert!(answer.get("attempts").is_none());
    let ask = |attempts: Value| service.app.site("npmjs.com", &json!("sign_up"), &Value::Null, &attempts);
    assert_eq!(ask(json!(5)).expect("an answer")["attempts"].as_array().map(Vec::len), Some(5));
    for attempts in [json!(51), json!(-1), json!(true), json!(1.0), json!("1")] {
        assert_eq!(status(ask(attempts)), 400);
    }
}

#[test]
fn a_lookup_covers_one_action() {
    let service = service();
    for action in schema::ACTIONS {
        service.submit(1, &record(json!({"action": action})));
    }
    for action in schema::ACTIONS {
        let answer = service.lookup("npmjs.com", action, &Value::Null);
        assert_eq!((&answer["attempt_count"], &answer["setups"][0]["action"]), (&json!(1), &json!(action)));
    }
    let empty = service.lookup("example.com", "sign_up", &default_setup());
    assert!(empty["meaning"].as_str().is_some_and(|text| text.starts_with("No records for sign_up")));
    let meaning = empty["recommendation"]["meaning"].as_str().expect("a meaning");
    assert!(meaning.starts_with("Check that sign_up matches"));
    for action in [Value::Null, json!(""), json!(["sign_in"]), json!("all")] {
        assert_eq!(status(service.app.site("npmjs.com", &action, &Value::Null, &json!(0))), 400);
    }
}

#[test]
fn a_write_is_signed_fresh_and_unique() {
    let service = service();
    let submit = |body: &Value| service.app.submit(body, "x");
    let body = submission(1, &valid(&record(json!({}))));
    assert_eq!(status(submit(&body)), 200);
    let again = submit(&body);
    assert_eq!(again, refused(409, "this signed submission was already received"));
    let mut tampered = submission(1, &valid(&record(json!({}))));
    tampered["payload"]["record"]["outcome"]["result"] = json!("hung");
    assert_eq!(submit(&tampered), refused(401, "bad signature"));
    let stale = signed(&key(1), "record", record(json!({})), NOW - 601.0, SIGNATURE_DOMAIN);
    assert_eq!(status(submit(&stale)), 400);
    let mut text = record(json!({}));
    text["check"]["message"] = json!("free text");
    assert_eq!(status(submit(&submission(1, &text))), 422);
    for body in [json!([]), json!({"payload": {}, "public_key": "x", "signature": "y"})] {
        assert_eq!(status(submit(&body)), 400);
    }
}

#[test]
fn writes_and_new_installs_are_limited_per_address() {
    let writes = service_with(Limits { write_ip: (2, 3600), ..LIMITS });
    let submit = |service: &Service, seed: u8, address: &str| {
        status(service.app.submit(&submission(seed, &valid(&record(json!({})))), address))
    };
    let statuses = [1, 1, 1].map(|seed| submit(&writes, seed, "198.51.100.1"));
    assert_eq!(statuses, [200, 200, 429]);
    assert_eq!(submit(&writes, 1, "198.51.100.2"), 200);
    let installs = service_with(Limits { new_key_ip: (1, 86400), ..LIMITS });
    let statuses = [1, 2, 1].map(|seed| submit(&installs, seed, "198.51.100.1"));
    assert_eq!(statuses, [200, 429, 200]);
}

#[test]
fn a_limit_counts_a_sliding_window() {
    let now = Arc::new(Mutex::new(0.0));
    let shown = Arc::clone(&now);
    let limits = Limits { read: (2, 60), ..LIMITS };
    let limiter = RateLimiter::new(limits, Clock::new(move || *shown.lock()));
    for (time, allowed) in
        [(0.0, true), (30.0, true), (59.0, false), (60.0, true), (61.0, false), (90.0, true)]
    {
        *now.lock() = time;
        assert_eq!(limiter.check(Kind::Read, "a").is_ok(), allowed, "{time}");
    }
    assert_eq!(limiter.check(Kind::Read, "a"), refused(429, "rate limit: at most 2 per 60 s"));
    assert_eq!(limiter.check(Kind::Read, "b"), Ok(()));
}

#[test]
fn an_install_withdraws_only_its_own_records() {
    let service = service();
    let wrong = service.submit(1, &record(json!({})));
    let wrong = wrong["record_id"].as_str().expect("an id");
    service.submit(2, &record(json!({"date": "2026-11-29"})));
    let withdraw = |body: &Value| service.app.withdraw(body, "x");
    let missing = |id: &str| refused(404, format!("no record {id} from this install: nothing was withdrawn"));
    assert_eq!(withdraw(&withdrawal(2, &[wrong], NOW)), missing(wrong));
    // One unknown id withdraws nothing.
    let unknown = "0".repeat(16);
    assert_eq!(withdraw(&withdrawal(1, &[wrong, &unknown], NOW)), missing(&unknown));
    assert_eq!(service.app.stats().expect("counts")["records"], 2);

    // A signature for a submission is no signature for a withdrawal.
    assert_eq!(status(withdraw(&submission(1, &valid(&record(json!({})))))), 400);
    let other_domain = signed(&key(1), "withdraw", json!([wrong]), NOW, SIGNATURE_DOMAIN);
    assert_eq!(status(withdraw(&other_domain)), 401);
    assert_eq!(status(withdraw(&withdrawal(1, &[wrong], NOW - 3600.0))), 400);
    let many: Vec<String> = (0..21).map(|number| format!("{number:016x}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for ids in [&[][..], &["XYZ"], &[wrong, wrong], &many] {
        assert_eq!(status(withdraw(&withdrawal(1, ids, NOW))), 400);
    }

    let body = withdrawal(1, &[wrong], NOW);
    let first = withdraw(&body).expect("withdrawn");
    assert_eq!((&first["withdrawn"], &first["records"][0]), (&json!([wrong]), &valid(&record(json!({})))));
    assert_eq!(status(withdraw(&body)), 409);
    // A new signed request gets the same record again and deletes nothing more.
    let again = withdraw(&withdrawal(1, &[wrong], NOW)).expect("the same answer");
    assert_eq!(again["records"], first["records"]);
    assert_eq!(service.app.stats().expect("counts")["records"], 1);
}

#[test]
fn withdrawn_copies_expire() {
    let service = service();
    let id = service.submit(1, &record(json!({})));
    let id = id["record_id"].as_str().expect("an id");
    service.app.withdraw(&withdrawal(1, &[id], NOW), "x").expect("withdrawn");
    let lookup = || drop(service.lookup("example.com", "checkout", &Value::Null));
    *service.now.lock() += 6.0 * 86400.0;
    lookup();
    assert_eq!(service.withdrawn_copies(), 1);
    // The seventh day after the withdrawal: gone before any answer, also a refused one.
    *service.now.lock() += 86400.0;
    let now = *service.now.lock();
    assert_eq!(status(service.app.withdraw(&withdrawal(1, &["0000000000000000"], now), "x")), 404);
    assert_eq!(service.withdrawn_copies(), 0);
    let db = rusqlite::Connection::open(&service.path).expect("the database");
    let keep =
        || db.execute("INSERT INTO withdrawn VALUES ('c', 'r', '{}', '2000-01-01')", []).expect("a row");
    keep();
    lookup();
    assert_eq!(service.withdrawn_copies(), 0);
    keep();
    drop(Store::open(&service.path).expect("the store again"));
    assert_eq!(service.withdrawn_copies(), 0);
}

#[cfg(unix)]
#[test]
fn only_the_owner_reads_the_file() {
    use std::os::unix::fs::PermissionsExt;
    let service = service();
    let mode = std::fs::metadata(&service.path).expect("the file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn mcp_has_read_only_tools() {
    let service = service();
    service.submit(1, &record(json!({})));
    let rpc = |method: &str, params: Value| {
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        service.app.mcp(&message).expect("an answer").expect("a response")
    };
    let init = &rpc("initialize", json!({"protocolVersion": "2025-03-26"}))["result"];
    assert_eq!(init["protocolVersion"], "2025-03-26");
    assert_eq!(
        rpc("initialize", json!({"protocolVersion": "1"}))["result"]["protocolVersion"],
        MCP_PROTOCOLS[0]
    );
    assert_eq!(service.app.mcp(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})), Ok(None));
    let tools = rpc("tools/list", json!({}));
    let tools = tools["result"]["tools"].as_array().expect("tools");
    assert!(tools.len() == 4 && tools.iter().all(|tool| tool["annotations"]["readOnlyHint"] == true));
    let call =
        |name: &str, arguments: Value| rpc("tools/call", json!({"name": name, "arguments": arguments}));
    let arguments = json!({"site": "npmjs.com", "action": "sign_up", "default_setup": default_setup()});
    let result = &call("lookup_site", arguments)["result"];
    assert_eq!(result["structuredContent"]["setups"][0]["verdict"], "refused");
    let text: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().expect("a text")).expect("JSON");
    assert_eq!(text, result["structuredContent"]);
    assert_eq!(call("lookup_site", json!({"site": "co.uk"}))["result"]["isError"], true);
    assert_eq!(
        call("get_stats", json!({"x": 1}))["result"]["content"][0]["text"],
        "unknown arguments: ['x']"
    );
    assert_eq!(call("submit", json!({}))["error"]["code"], -32602);
    assert_eq!(rpc("resources/list", json!({}))["error"]["code"], -32601);
    assert_eq!(status(service.app.mcp(&json!([])).map(Option::unwrap_or_default)), 400);
}

/// A server on a free port, and the answer to a raw request.
fn exchange(service: Service, requests: &[&[u8]]) -> Vec<String> {
    let Service { app, _folder, .. } = service;
    let server = Server::bind(app, "127.0.0.1", 0).expect("a server");
    let address = server.address().expect("its address");
    std::thread::spawn(move || server.run());
    let send = |request: &&[u8]| {
        let mut stream = TcpStream::connect(address).expect("a connection");
        stream.write_all(request).expect("sent");
        let mut answer = Vec::new();
        // Unread data of a request can end the connection early.
        let _ = stream.read_to_end(&mut answer);
        String::from_utf8(answer).expect("UTF-8")
    };
    requests.iter().map(send).collect()
}

#[test]
fn an_unread_body_is_never_a_second_request() {
    let hidden = json::compact(&submission(1, &valid(&record(json!({})))));
    let inner = format!("POST /v1/attempts HTTP/1.1\r\nContent-Length: {}\r\n\r\n{hidden}", hidden.len());
    let outer = format!("POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{inner}", inner.len());
    let chunked = b"POST /v1/lookup HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let answers = exchange(service(), &[outer.as_bytes(), chunked, b"GET /v1/stats HTTP/1.0\r\n\r\n"]);
    assert!(answers[0].starts_with("HTTP/1.0 404 ") && answers[0].matches("HTTP/1.").count() == 1);
    assert!(answers[1].starts_with("HTTP/1.0 400 "));
    assert!(answers[2].contains("\"records\": 0"));
}

#[test]
fn the_http_answers_have_fixed_forms() {
    let twice = br#"{"site":"npmjs.com","action":"sign_in","action":"checkout"}"#;
    let twice =
        [format!("POST /v1/lookup HTTP/1.0\r\nContent-Length: {}\r\n\r\n", twice.len()).as_bytes(), twice]
            .concat();
    let answers = exchange(
        service(),
        &[
            b"GET /healthz HTTP/1.1\r\n\r\n",
            b"HEAD /v1/schema HTTP/1.1\r\n\r\n",
            b"GET /mcp HTTP/1.1\r\n\r\n",
            b"DELETE /v1/sites HTTP/1.1\r\n\r\n",
            b"BREW / HTTP/1.1\r\n\r\n",
            b"OPTIONS /mcp HTTP/1.1\r\n\r\n",
            b"GET /v1/sites/npmjs.com?action=sign_in&action=sign_up HTTP/1.1\r\n\r\n",
            b"GET /v1/sites?vendor=&limit= HTTP/1.1\r\n\r\n",
            &twice,
            b"GET /healthz\r\n\r\n",
            b"GET / HTTP/2.0\r\n\r\n",
        ],
    );
    assert!(answers[0].starts_with("HTTP/1.0 200 OK\r\nServer: akdbx-site-access \r\nDate: "));
    assert!(answers[0].ends_with("Connection: close\r\n\r\n{\n \"ok\": true\n}"));
    assert!(answers[1].starts_with("HTTP/1.0 200 ") && answers[1].ends_with("\r\n\r\n"));
    assert!(answers[2].starts_with("HTTP/1.0 405 ") && answers[2].contains("\r\nAllow: POST\r\n"));
    assert!(answers[3].starts_with("HTTP/1.0 405 "));
    assert!(answers[4].starts_with("HTTP/1.0 501 Unsupported method ('BREW')\r\n"));
    assert!(answers[5].starts_with("HTTP/1.0 204 No Content\r\n"));
    assert!(answers[6].contains("give exactly one action"));
    assert!(answers[7].contains("\"sites\": []"));
    assert!(answers[8].contains("give exactly one action"));
    assert_eq!(answers[9], "{\n \"ok\": true\n}");
    assert_eq!(answers[10], "");
}

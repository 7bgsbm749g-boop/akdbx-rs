use super::*;
use crate::testing::{Bench, titled};
use akdbx_kdbx::NewEntry;

const VALUE: &str = "SynthSink-00112233445566778899aabbccddeeff";
const ORIGIN: &str = "https://login.example.com";
const GONE: &str = "unknown or expired handle; search again";

fn bench() -> Bench {
    Bench::with(|vault| {
        let root = vault.root_group().unwrap();
        let web = vault.add_group(root, "Web");
        for (title, url) in [("Synthetic site", "https://example.test/login"), ("Portal", ORIGIN)] {
            let fields = NewEntry {
                title,
                username: "synthetic-client-id",
                password: "old password",
                url: Some(url),
                notes: None,
                otp: None,
            };
            vault.add_entry(web, fields);
        }
    })
}

fn found(bench: &Bench, title: &str) -> Value {
    bench.ask(json!({"action": "search", "query": title}))["entries"][0].clone()
}

fn metadata_of(found: &Value) -> Value {
    json!({"title": found["title"], "username": found["username"], "url": found["url"],
           "group": found["group"]})
}

fn new_record(title: &str, url: &str) -> Value {
    json!({"action": "capture-secret", "capture_protocol": 1, "target": "t", "field": "client_secret",
           "create": true, "start_deadline": 1002.0,
           "metadata": {"title": title, "username": "app", "url": url, "group": "Web"}})
}

fn into_entry(bench: &Bench, title: &str) -> Value {
    let found = found(bench, title);
    json!({"action": "capture-secret", "capture_protocol": 1, "target": "t", "field": "client_secret",
           "handle": found["handle"], "start_deadline": 1002.0, "metadata": metadata_of(&found)})
}

/// Capture a value that is on a page of the portal.
fn capture_as(bench: &Bench, request: &Value, registrar: bool, value: &str) -> Value {
    let _vault = bench.broker.lock_vault();
    let request = request.as_object().unwrap();
    let read = |origins: &[Origin], _| {
        let on_page = origins.contains(&exact_origin(ORIGIN).unwrap());
        on_page.then(|| Zeroizing::new(value.to_owned()))
    };
    store(&bench.broker, request, registrar, "d", read).unwrap_or_else(|error| error.answer("other"))
}

fn capture(bench: &Bench, request: &Value) -> Value {
    capture_as(bench, request, false, VALUE)
}

#[test]
fn a_new_record_gets_the_value_as_a_protected_field() {
    let bench = bench();
    let request = new_record("App", "https://login.example.com/apps/1");
    let saved = capture(&bench, &request);
    let receipt = json!({"ok": true, "state": "saved", "created": true, "field": "client_secret",
                         "length": VALUE.len(), "metadata": request["metadata"], "capture_delivery": "d"});
    assert_eq!(saved, receipt);
    let vault = bench.saved();
    let entry = titled(&vault, "App")[0];
    assert_eq!(entry.field(&vault, "client_secret"), Some(VALUE));
    assert!(entry.is_protected(&vault, "client_secret"));
    assert_eq!(entry.field(&vault, CAPTURED_FIELDS), Some("client_secret"));
    assert_eq!(entry.field(&vault, SECRET_RECORD), Some("v1"));
    let record = found(&bench, "App");
    assert_eq!(
        (&record["secret_record"], &record["captured_fields"]),
        (&json!(true), &json!(["client_secret"]))
    );
    assert_eq!(capture(&bench, &request)["error"], DUPLICATE);
    // A record on another site than the page.
    assert_eq!(capture(&bench, &new_record("Other", "https://example.org/apps/1"))["error"], REFUSED);
}

#[test]
fn an_entry_keeps_its_password_and_an_old_field_needs_replace() {
    let bench = bench();
    let saved = capture(&bench, &into_entry(&bench, "Portal"));
    assert_eq!((&saved["ok"], &saved["created"]), (&json!(true), &json!(false)));
    let mut second = into_entry(&bench, "Portal");
    let refused = capture(&bench, &second);
    assert_eq!(refused["error"], "entry already has this field; pass --replace to replace it");
    // The refused request used up its handle.
    assert_eq!(capture(&bench, &second)["error"], GONE);
    second["handle"] = found(&bench, "Portal")["handle"].clone();
    second["replace"] = json!(true);
    bench.wait(2.0);
    second["start_deadline"] = json!(1004.0);
    assert_eq!(capture_as(&bench, &second, false, "another-value")["ok"], true);
    let vault = bench.saved();
    let entry = titled(&vault, "Portal")[0];
    assert_eq!(entry.field(&vault, "client_secret"), Some("another-value"));
    assert_eq!(entry.password(&vault), Some("old password"));
    let mut wrong = into_entry(&bench, "Portal");
    wrong["start_deadline"] = json!(1004.0);
    wrong["metadata"]["title"] = json!("Another");
    assert_eq!(capture(&bench, &wrong)["error"], MISMATCH);
}

#[test]
fn unusable_values_names_and_requests_save_nothing() {
    let bench = bench();
    let before = bench.bytes();
    let request = new_record("App", ORIGIN);
    let long = "x".repeat(MAX_VALUE + 1);
    for value in ["", "two words", "line\nbreak", &long, "tab\there", "zero\u{200b}width"] {
        assert_eq!(capture_as(&bench, &request, false, value)["error"], REFUSED, "{value:?}");
    }
    for field in ["Password", "URL", "otp", "akdbx.card", "KP2A_URL", "TOTP_Seed", "a b", "", "1x"] {
        let mut request = request.clone();
        request["field"] = json!(field);
        assert!(capture(&bench, &request)["error"].as_str().unwrap().starts_with("invalid field name"));
    }
    for (key, value) in [("capture_protocol", json!(2)), ("handle", json!("h")), ("replace", json!(true))] {
        let mut request = request.clone();
        request[key] = value;
        assert_eq!(capture(&bench, &request)["error"], "invalid secret capture request; nothing saved");
    }
    for deadline in [json!(1000.0), json!(1004.5), json!(true), json!(null)] {
        let mut request = request.clone();
        request["start_deadline"] = deadline;
        let expired = "secret capture not started: request expired; nothing saved";
        assert_eq!(capture(&bench, &request)["error"], expired);
    }
    assert_eq!(bench.bytes(), before);
    // Without a pin the request is not looked at.
    assert_eq!(bench.ask(request)["error"], REFUSED);
}

#[test]
fn a_protected_list_of_captured_fields_stays_as_it_is() {
    let bench = bench();
    bench.change(|vault| {
        titled(vault, "Portal")[0].set_field(vault, CAPTURED_FIELDS, "keep", Some(true));
    });
    let before = bench.bytes();
    assert!(found(&bench, "Portal").get("captured_fields").is_none());
    assert_eq!(capture(&bench, &into_entry(&bench, "Portal"))["error"], PROTECTED_LIST);
    assert_eq!(bench.bytes(), before);
}

#[test]
fn a_registrar_key_is_bound_to_its_account() {
    let bench = bench();
    bench.change(|vault| {
        let entry = titled(vault, "Portal")[0];
        entry.set_field(vault, "UserName", "synthetic", None);
    });
    let mut request = into_entry(&bench, "Portal");
    request["field"] = json!(namecheap::FIELD);
    assert_eq!(capture_as(&bench, &request, true, "not a key")["error"], REFUSED);
    request["handle"] = found(&bench, "Portal")["handle"].clone();
    let key = "0123456789abcdef0123456789abcdef";
    assert_eq!(capture_as(&bench, &request, true, key)["ok"], true);
    let vault = bench.saved();
    let entry = titled(&vault, "Portal")[0];
    assert_eq!(entry.field(&vault, namecheap::OWNER), Some("synthetic"));
    assert!(entry.is_protected(&vault, namecheap::OWNER));
    // Neither route changes a bound key.
    for registrar in [false, true] {
        request["handle"] = found(&bench, "Portal")["handle"].clone();
        request["replace"] = json!(true);
        assert_eq!(capture_as(&bench, &request, registrar, key)["error"], REFUSED);
    }
}

#[cfg(unix)]
mod delivery {
    use super::*;
    use crate::sink_helper::validate_sink;
    use crate::testing::private_folder;

    fn sinks(bench: &Bench) -> (tempfile::TempDir, std::path::PathBuf, SecretCaptures) {
        let (keep, folder) = private_folder();
        let path = folder.join("app.env");
        let owner = crate::users::by(crate::users::Key::Uid(crate::runtime::own_uid())).unwrap();
        let group = nix_group(&folder);
        let definition = json!({
            "writer": "direct", "field": "client_secret", "entry_origin": ORIGIN, "path": path,
            "key": "APP_CLIENT_SECRET", "owner": owner.name, "group": group, "mode": "0600",
        });
        let sinks = vec![validate_sink("app-env", &definition).unwrap()];
        assert_eq!(capture(bench, &new_record("App", ORIGIN))["ok"], true);
        assert_eq!(capture(bench, &new_record("App 2", ORIGIN))["error"], DUPLICATE);
        (keep, path, SecretCaptures::new(Config { sinks, ..Config::default() }))
    }

    /// The name of the group of a folder that this test made.
    fn nix_group(folder: &std::path::Path) -> String {
        let format = if cfg!(target_os = "macos") { ["-f", "%Sg"] } else { ["-c", "%G"] };
        let output = std::process::Command::new("stat").args(format).arg(folder).output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn deliver_to(secrets: &SecretCaptures, bench: &Bench, handle: &Value, sink: &str, field: &str) -> Value {
        let request = json!({"action": "deliver-secret", "sink_protocol": 1, "sink": sink, "field": field,
                             "handle": handle});
        secrets.dispatch(&bench.broker, request.as_object().unwrap(), &|| true)
    }

    #[test]
    fn a_captured_field_goes_only_to_its_sink() {
        let bench = bench();
        let (_keep, path, secrets) = sinks(&bench);
        assert_eq!(secrets.capabilities()["secret_sinks"], json!(["app-env"]));
        for (sink, field, title) in [
            ("missing", "client_secret", "App"),
            ("../app-env", "client_secret", "App"),
            ("app-env", "other", "App"),
            ("app-env", "client_secret", "Synthetic site"),
            ("app-env", "client_secret", "Portal"),
        ] {
            let handle = &found(&bench, title)["handle"];
            let refused = deliver_to(&secrets, &bench, handle, sink, field);
            assert_eq!(refused["ok"], false, "{sink} {field} {title}");
            // One use of the handle, also for a refusal.
            assert_eq!(deliver_to(&secrets, &bench, handle, sink, field)["error"], GONE);
        }
        assert!(!path.exists());
        let handle = &found(&bench, "App")["handle"];
        let receipt = deliver_to(&secrets, &bench, handle, "app-env", "client_secret");
        let whole = json!({"ok": true, "state": "delivered", "sink": "app-env", "field": "client_secret",
                           "restarted": null});
        assert_eq!(receipt, whole);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("APP_CLIENT_SECRET={VALUE}\n"));
    }

    #[test]
    fn only_a_protected_field_in_the_list_leaves_the_vault() {
        let bench = bench();
        let (_keep, path, secrets) = sinks(&bench);
        for (protected, list) in [(false, "client_secret"), (true, "other")] {
            bench.change(|vault| {
                let entry = titled(vault, "App")[0];
                entry.set_field(vault, "client_secret", VALUE, Some(protected));
                entry.set_field(vault, CAPTURED_FIELDS, list, Some(false));
            });
            let handle = &found(&bench, "App")["handle"];
            let refused = deliver_to(&secrets, &bench, handle, "app-env", "client_secret");
            assert_eq!(refused["ok"], false);
        }
        assert!(!path.exists());
    }
}

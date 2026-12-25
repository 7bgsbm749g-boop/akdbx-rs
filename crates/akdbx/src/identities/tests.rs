use super::*;
use crate::testing::{Bench, RecordingTargets, titled};
use akdbx_kdbx::{Group, NewEntry};
use std::sync::Arc;

const LABEL: &str = "Sample shipping";
const TEL: &str = "+49 30 000000";
const EMAIL: &str = "synthetic-only@example.test";

fn values(fields: &[(&str, &str)]) -> Values {
    fields.iter().map(|(field, value)| ((*field).to_owned(), Zeroizing::new((*value).to_owned()))).collect()
}

fn begin(bench: &Bench, title: &str, fields: Value) -> Value {
    bench.ask(json!({"action": "create-identity", "identity_protocol": 1, "fields": fields,
                     "metadata": {"title": title, "group": "Web"}}))
}

fn begin_update(bench: &Bench, fields: Value) -> Value {
    bench.ask(json!({"action": "update-identity", "identity_protocol": 1, "fields": fields,
                     "handle": handle(bench), "metadata": {"title": LABEL, "group": "Web"}}))
}

fn submit(bench: &Bench, prepared: &Value, fields: &[(&str, &str)], title: Option<&str>) -> Value {
    let handle = prepared["write_handle"].as_str().unwrap_or_else(|| panic!("{prepared}"));
    bench.broker.writes.save_identity(&bench.broker, handle, &values(fields), true, title)
}

fn status(bench: &Bench, prepared: &Value) -> Value {
    bench.ask(json!({"action": "write-status", "write_handle": prepared["write_handle"]}))
}

fn search(bench: &Bench, more: Value) -> Vec<Value> {
    let mut request = json!({"action": "search-identities", "identity_protocol": 1});
    request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    bench.ask(request)["entries"].as_array().unwrap().clone()
}

fn handle(bench: &Bench) -> Value {
    search(bench, json!({"query": LABEL}))[0]["handle"].clone()
}

fn stored(vault: &Vault, entry: Entry) -> Vec<(String, String)> {
    let mut found: Vec<_> = SAVE_FIELDS
        .iter()
        .filter(|(field, _)| entry.has_field(vault, &property_key(field)))
        .map(|(field, _)| {
            assert!(entry.is_protected(vault, &property_key(field)));
            ((*field).to_owned(), entry.field(vault, &property_key(field)).unwrap().to_owned())
        })
        .collect();
    found.sort();
    found
}

fn pairs(fields: &[(&str, &str)]) -> Vec<(String, String)> {
    fields.iter().map(|(field, value)| ((*field).to_owned(), (*value).to_owned())).collect()
}

fn bench_with(fields: &[(&str, &str)]) -> Bench {
    let bench = Bench::new();
    let names: Vec<&str> = fields.iter().map(|(field, _)| *field).collect();
    let prepared = begin(&bench, LABEL, json!(names));
    assert_eq!(submit(&bench, &prepared, fields, None)["ok"], true);
    // The saved identity has the time of the computer, so a change needs a later second.
    bench.wait(10.0);
    bench
}

fn add_identity(vault: &mut Vault, group: Group, title: &str, fields: &[(&str, &str)]) -> Entry {
    let entry = vault.add_entry(group, NewEntry { title, ..Default::default() });
    entry.set_field(vault, IDENTITY, "v1", Some(false));
    for (field, value) in fields {
        entry.set_field(vault, &property_key(field), value, Some(true));
    }
    entry
}

#[test]
fn the_field_lists_agree() {
    let names = |fields: &[(&'static str, &str)]| fields.iter().map(|(field, _)| *field).collect::<Vec<_>>();
    assert_eq!(names(FIELDS), WEB_FILL_FIELDS[..14]);
    assert_eq!(names(&SAVE_FIELDS)[14], "bday");
    assert_eq!(FILL_FIELDS.last(), Some(&"street-address"));
    assert_eq!(ANDROID_FILL_FIELDS.last(), Some(&"tel-national"));
    assert_eq!(WEB_FILL_FIELDS[16..], BDAY_FIELDS);
}

#[test]
fn a_new_identity_keeps_only_the_filled_fields() {
    let bench = Bench::new();
    let prepared = bench.ask(json!({"action": "create-identity", "identity_protocol": 1,
                                    "metadata": {"title": LABEL, "group": "Web"}}));
    let mut fields: Vec<(&str, &str)> = FIELDS.iter().map(|(field, _)| (*field, "")).collect();
    fields[7].1 = " Synthetic\u{200c} City ";
    fields[10].1 = "nz";
    fields[12].1 = TEL;
    assert_eq!(
        submit(&bench, &prepared, &fields, Some("  ")),
        json!({"ok": true, "state": "saved", "title": LABEL, "group": "Web"})
    );
    let vault = bench.saved();
    let [entry] = titled(&vault, LABEL)[..] else { panic!("one identity") };
    let expected = [("address-level2", "Synthetic\u{200c} City"), ("country", "NZ"), ("tel", TEL)];
    assert_eq!(stored(&vault, entry), pairs(&expected));
    let logins = bench.ask(json!({"action": "search", "query": ""}));
    assert_eq!(logins["entries"].as_array().unwrap().len(), 1);
    assert_eq!(submit(&bench, &prepared, &fields, None), refused("invalid or expired identity save"));
}

#[test]
fn an_update_changes_only_the_filled_fields_in_one_version() {
    let bench = bench_with(&[("tel", TEL), ("name", "Élodie")]);
    let prepared = begin_update(&bench, json!(["name", "email"]));
    let answer = submit(&bench, &prepared, &[("name", ""), ("email", EMAIL)], Some("Renamed shipping"));
    let shown = json!({"ok": true, "state": "saved", "title": "Renamed shipping", "group": "Web"});
    assert_eq!((&answer, &status(&bench, &prepared)), (&shown, &shown));
    bench.broker.writes.keep_receipts();
    assert_eq!(status(&bench, &prepared), shown);
    let vault = bench.saved();
    let [entry] = titled(&vault, "Renamed shipping")[..] else { panic!("one identity") };
    assert_eq!(stored(&vault, entry), pairs(&[("email", EMAIL), ("name", "Élodie"), ("tel", TEL)]));
    let [before] = entry.history(&vault)[..] else { panic!("one version") };
    assert_eq!(before.title(&vault), Some(LABEL));
    assert_eq!(stored(&vault, before), pairs(&[("name", "Élodie"), ("tel", TEL)]));
    assert!(entries::modified(&vault, entry) > entries::modified(&vault, before));
}

#[test]
fn a_mistake_keeps_the_page_open() {
    let bench = bench_with(&[("tel", TEL)]);
    let other = begin(&bench, "Other", json!(["email"]));
    assert_eq!(submit(&bench, &other, &[("email", EMAIL)], None)["ok"], true);
    bench.wait(10.0);
    let before = bench.bytes();
    let update = begin_update(&bench, json!(["country", "bday"]));
    let long = "é".repeat(2049);
    let title = "Enter a title without line breaks or control characters, up to 4096 bytes.";
    let field = "enter at least one field and use a two-letter country code if provided";
    let day = "Enter a valid date of birth that is not in the future.";
    let invalid = "invalid or expired identity save";
    for (country, bday, new_title, error) in [
        ("", "", None, field),
        ("NZL", "", None, field),
        ("Ñ", "", None, field),
        ("N\nZ", "", None, invalid),
        ("NZ", "2001-02-30", None, day),
        ("NZ", "0000-01-01", None, day),
        ("NZ", "9999-01-01", None, day),
        ("NZ", " 2001-02-03", None, day),
        ("NZ", "2001-2-3", None, day),
        ("NZ", "", Some("line\nbreak"), title),
        ("NZ", "", Some("line\u{2028}separator"), title),
        ("NZ", "", Some(long.as_str()), title),
        (
            "NZ",
            "",
            Some("Other"),
            "An identity with this title already exists in this group. Choose another title.",
        ),
    ] {
        let answer = submit(&bench, &update, &[("country", country), ("bday", bday)], new_title);
        assert_eq!(answer, refused(error), "{country:?} {bday:?} {new_title:?}");
    }
    assert_eq!(submit(&bench, &update, &[("country", "NZ")], None), refused(invalid));
    assert_eq!(submit(&bench, &update, &[("country", "NZ"), ("tel", TEL)], None), refused(invalid));
    let handle = update["write_handle"].as_str().unwrap();
    let fields = values(&[("country", "NZ"), ("bday", "2001-02-03")]);
    let unconfirmed = bench.broker.writes.save_identity(&bench.broker, handle, &fields, false, None);
    assert_eq!(unconfirmed, refused(invalid));
    assert_eq!(status(&bench, &update), json!({"ok": true, "state": "pending"}));
    assert_eq!(bench.bytes(), before);
    let fields = [("country", "NZ"), ("bday", "2001-02-03")];
    assert_eq!(submit(&bench, &update, &fields, None)["ok"], true);
}

#[test]
fn a_changed_vault_ends_the_page() {
    let bench = bench_with(&[("tel", TEL)]);
    let stale = begin_update(&bench, json!(["email"]));
    let other = begin(&bench, "Other", json!(["tel"]));
    assert_eq!(submit(&bench, &other, &[("tel", TEL)], None)["ok"], true);
    assert_eq!(submit(&bench, &stale, &[("email", EMAIL)], None)["ok"], false);
    assert_eq!(status(&bench, &stale)["state"], "failed");
    // The selected identity has another title when the save starts.
    let gone = begin_update(&bench, json!(["email"]));
    bench.change_open(|vault| titled(vault, LABEL)[0].set_field(vault, "Title", "Moved", None));
    let error = "identity save failed; vault update not confirmed";
    assert_eq!(submit(&bench, &gone, &[("email", EMAIL)], None), refused(error));
    assert_eq!(status(&bench, &gone), json!({"ok": true, "state": "failed", "error": error}));
    let vault = bench.saved();
    assert_eq!(stored(&vault, titled(&vault, LABEL)[0]), pairs(&[("tel", TEL)]));
}

#[test]
fn an_update_needs_the_exact_and_unique_selection() {
    let bench = bench_with(&[("tel", TEL)]);
    let update = |changes: Value| {
        let mut request = json!({"action": "update-identity", "identity_protocol": 1, "fields": ["email"],
                                 "handle": handle(&bench), "metadata": {"title": LABEL, "group": "Web"}});
        request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
        bench.ask(request)
    };
    let login = bench.ask(json!({"action": "search", "query": "Site"}))["entries"][0]["handle"].clone();
    for changes in [
        json!({"metadata": {"title": "Sample", "group": "Web"}}),
        json!({"metadata": {"title": LABEL, "group": ""}}),
        json!({"metadata": {"title": LABEL}}),
        json!({"handle": login}),
        json!({"handle": "f".repeat(64)}),
        json!({"fields": null}),
        json!({"fields": []}),
        json!({"fields": ["street-address"]}),
        json!({"fields": ["email", "email"]}),
        json!({"fields": ["email", 1]}),
        json!({"valid_minutes": 0}),
        json!({"identity_protocol": 2}),
        json!({"identity_protocol": true}),
        json!({"more": 1}),
    ] {
        assert_eq!(update(changes.clone()), refused(REFUSED), "{changes}");
    }
    // A refused protocol uses up the handle too.
    let used = handle(&bench);
    update(json!({"identity_protocol": 2, "handle": used}));
    assert_eq!(update(json!({"handle": used})), refused(REFUSED));
    // The path `Web/Work/Travel` names two groups, but only one has this identity.
    bench.change_open(|vault| {
        let web = titled(vault, LABEL)[0].parent(vault).unwrap();
        vault.add_group(web, "Work/Travel");
        let work = vault.add_group(web, "Work");
        let travel = vault.add_group(work, "Travel");
        add_identity(vault, travel, "Nested", &[("tel", TEL)]);
    });
    let nested = search(&bench, json!({"query": "Nested"}))[0]["handle"].clone();
    let metadata = json!({"title": "Nested", "group": "Web/Work/Travel"});
    assert_eq!(update(json!({"handle": nested, "metadata": metadata}))["state"], "pending");
    let first = handle(&bench);
    bench.change_open(|vault| {
        let web = titled(vault, LABEL)[0].parent(vault).unwrap();
        add_identity(vault, web, LABEL, &[]);
    });
    let twin = json!({"action": "update-identity", "identity_protocol": 1, "fields": ["email"], "handle": first,
                      "metadata": {"title": LABEL, "group": "Web"}});
    assert_eq!(bench.ask(twin), refused(REFUSED));
    // An entry without a readable identifier cannot be selected again.
    let bench = bench_with(&[("tel", TEL)]);
    bench.change_open(|vault| titled(vault, LABEL)[0].set_child(vault, "UUID", "x"));
    assert_eq!(begin_update(&bench, json!(["email"])), refused(FAILED));
}

#[test]
fn a_search_leaves_out_identities_with_the_same_label() {
    let bench = Bench::new();
    bench.change_open(|vault| {
        let root = vault.root_group().unwrap();
        let ambiguous = vault.add_group(root, "Ambiguous");
        let personal = vault.add_group(root, "Personal");
        for number in 0..40 {
            add_identity(vault, ambiguous, &format!("Home {}", number / 2), &[]);
        }
        add_identity(vault, personal, "Straße Home", &[]);
        let literal = vault.add_group(root, "Work/Travel");
        let work = vault.add_group(root, "Work");
        let nested = vault.add_group(work, "Travel");
        add_identity(vault, literal, LABEL, &[]);
        add_identity(vault, nested, LABEL, &[]);
        let damaged = add_identity(vault, personal, "Damaged Home", &[]);
        damaged.set_field(vault, IDENTITY, "v2", Some(false));
    });
    let titles = |more: Value| -> Vec<String> {
        search(&bench, more).iter().map(|entry| entry["title"].as_str().unwrap().to_owned()).collect()
    };
    assert_eq!(titles(json!({"query": "HOME"})), ["Straße Home"]);
    assert_eq!(titles(json!({"query": "strasse"})), ["Straße Home"]);
    assert_eq!(titles(json!({"query": "home", "exact": true})), [""; 0]);
    assert_eq!(titles(json!({"query": "Straße Home", "exact": true, "group": "Personal"})), ["Straße Home"]);
    assert_eq!(titles(json!({"query": LABEL, "exact": true, "group": "Work/Travel"})), [""; 0]);
    for more in [
        json!({"exact": 1}),
        json!({"exact": null}),
        json!({"query": "x".repeat(501)}),
        json!({"query": "a\u{2029}"}),
        json!({"group": null}),
        json!({"group": "é".repeat(2049)}),
        json!({"more": 1}),
    ] {
        let mut request = json!({"action": "search-identities", "identity_protocol": 1});
        request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        assert_eq!(bench.ask(request), refused(REFUSED), "{more}");
    }
}

#[test]
fn a_search_answer_fits_in_one_message() {
    let bench = Bench::new();
    bench.change_open(|vault| {
        let root = vault.root_group().unwrap();
        for number in 0..30 {
            add_identity(vault, root, &format!("{number:02}{}", "é".repeat(1000)), &[]);
        }
        add_identity(vault, root, "short", &[]);
    });
    let answer = bench.ask(json!({"action": "search-identities", "identity_protocol": 1}));
    assert!(json::compact(&answer).len() <= MAX_MESSAGE);
    // A short label after the long ones still fits.
    let entries = answer["entries"].as_array().unwrap();
    assert_eq!((entries.len(), &entries[entries.len() - 1]["title"]), (11, &json!("short")));
}

fn fill(bench: &Bench, targets: &RecordingTargets, field: &str, pin: Value, more: Value) -> Option<String> {
    let mut request = json!({"action": "fill-identity", "identity_protocol": 1, "handle": handle(bench),
                             "target": pin.to_string(), "field": field,
                             "start_deadline": bench.broker.clock.now() + 3.0});
    request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    let answer = bench.ask(request);
    let delivered = targets.delivered.lock().pop();
    assert_eq!(std::mem::take(&mut *targets.closed.lock()), 1);
    match &delivered {
        Some(_) => assert_eq!(answer, json!({"ok": true, "filled": field})),
        None => assert_eq!(answer, failure("identity", false)),
    }
    delivered.map(|(_, value, _)| value)
}

fn bench_for_fills(tel: &str) -> (Bench, RecordingTargets) {
    let (bench, targets) = (Bench::new(), RecordingTargets::default());
    bench.change_open(|vault| {
        let root = vault.root_group().unwrap();
        let fields = [
            ("tel", tel),
            ("email", EMAIL),
            ("address-line1", "12 Synthetic Avenue"),
            ("address-line3", "Suite B"),
            ("country", "nz"),
            ("bday", "2001-02-03"),
            ("postal-code", ""),
        ];
        add_identity(vault, root, LABEL, &fields);
    });
    bench.broker.identities.targets.set(Arc::new(targets.clone()));
    (bench, targets)
}

#[test]
fn a_fill_delivers_the_one_detail_of_its_pin() {
    let (bench, targets) = bench_for_fills(TEL);
    for (field, value) in [
        ("email", Some(EMAIL)),
        ("street-address", Some("12 Synthetic Avenue\nSuite B")),
        ("bday", Some("2001-02-03")),
        ("bday-day", Some("03")),
        ("bday-month", Some("02")),
        ("bday-year", Some("2001")),
        ("postal-code", None),
        ("name", None),
        // No page can have saved a code in lower case.
        ("country", None),
        ("password", None),
        ("tel-national", None),
    ] {
        let found = fill(&bench, &targets, field, json!({"field": field}), json!({}));
        assert_eq!(found.as_deref(), value, "{field}");
    }
    assert_eq!(fill(&bench, &targets, "email", json!({"field": "tel"}), json!({})), None);
    for more in [
        json!({"handle": "x"}),
        json!({"identity_protocol": 2}),
        json!({"more": 1}),
        json!({"notify_page": false}),
        json!({"format": "national"}),
        json!({"start_deadline": 1.0}),
    ] {
        assert_eq!(fill(&bench, &targets, "email", json!({"field": "email"}), more), None);
    }
    assert!(
        fill(&bench, &targets, "email", json!({"field": "email"}), json!({"notify_page": true})).is_some()
    );
    let gone = json!({"action": "fill-identity", "identity_protocol": 1, "handle": handle(&bench),
                      "target": "{\"field\": \"email\"}", "field": "email",
                      "start_deadline": bench.broker.clock.now() + 3.0});
    let answer = bench.broker.dispatch(gone.as_object().unwrap(), Some(&|| false));
    assert_eq!(answer, failure("identity", false));
    assert!(targets.delivered.lock().is_empty());
}

#[test]
fn a_fill_formats_only_the_delivered_phone_number() {
    let (bench, targets) = bench_for_fills(TEL);
    let formatted = |more: Value| fill(&bench, &targets, "tel", json!({"field": "tel"}), more);
    for (more, delivered) in [
        (json!({}), Some(TEL)),
        (json!({"format": "national"}), Some("30000000")),
        (json!({"format": "national", "calling_code": "49"}), Some("30000000")),
        (json!({"format": "national", "calling_code": "44"}), None),
        (json!({"format": "international"}), Some("+4930000000")),
        (json!({"format": "international", "calling_code": "49"}), Some("+4930000000")),
        (json!({"calling_code": "49"}), None),
        (json!({"format": "e164"}), None),
        (json!({"format": null}), None),
        (json!({"format": "national", "calling_code": "+49"}), None),
        (json!({"format": "national", "calling_code": 49}), None),
        (json!({"notify_page": 1}), None),
    ] {
        assert_eq!(formatted(more.clone()).as_deref(), delivered, "{more}");
    }
    let national =
        |more: Value| fill(&bench, &targets, "tel-national", json!({"field": "tel-national"}), more);
    let both = json!({"format": "national", "calling_code": "49"});
    assert_eq!(national(both).as_deref(), Some("30000000"));
    assert_eq!(national(json!({"format": "national"})), None);
    assert_eq!(national(json!({"format": "international", "calling_code": "49"})), None);
}

#[test]
fn a_pin_for_one_digit_gets_only_the_last_digits() {
    let (bench, targets) = bench_for_fills("+1 (555) 010-0128");
    let digits = |of_last: Value, more: Value| {
        let pin = json!({"field": "tel", "request": {"phone_digit": 1, "of_last": of_last}});
        fill(&bench, &targets, "tel", pin, more)
    };
    assert_eq!(digits(json!(4), json!({})).as_deref(), Some("0128"));
    assert_eq!(digits(json!(8), json!({"notify_page": true})).as_deref(), Some("50100128"));
    for of_last in [json!(1), json!(9), json!(4.0), json!(null)] {
        assert_eq!(digits(of_last, json!({})), None);
    }
    assert_eq!(digits(json!(4), json!({"format": "national"})), None);
    let pin = json!({"field": "email", "request": {"phone_digit": 1, "of_last": 4}});
    assert_eq!(fill(&bench, &targets, "email", pin, json!({})), None);
}

#[test]
fn a_refused_pin_names_its_reason() {
    let bench = Bench::new();
    let pin = |selector: &str, protocol: i64| {
        bench.ask(
            json!({"action": "pin-identity-target", "identity_protocol": protocol, "selector": selector}),
        )
    };
    assert_eq!(pin("field", 1), failure("identity", false));
    bench.broker.identities.targets.set(Arc::new(RecordingTargets::default()));
    assert_eq!(pin("field", 1)["target"], "t");
    assert_eq!(pin("field", 2), failure("identity", false));
    assert_eq!(pin("slot", 1), refused("browser slot invalid"));
    assert_eq!(pin("covered", 1), crate::reasons::refusal("field-covered", "identity fill"));
}

#[test]
fn the_status_names_the_protocols() {
    let bench = Bench::new();
    let status = bench.ask(json!({"action": "ping"}));
    let status = status.as_object().unwrap();
    assert_eq!(status["identity_tel_formats"], json!(["national", "international"]));
    assert_eq!(status["card_edit_protocol"], 1);
    assert!(supports_bday(status) && supports_tel_national(status));
    assert!(!supports_bday(json!({"identity_bday_protocol": true}).as_object().unwrap()));
}

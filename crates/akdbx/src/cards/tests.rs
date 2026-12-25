use super::*;
use crate::testing::{Bench, RecordingTargets, titled};
use akdbx_kdbx::NewEntry;
use chrono::TimeDelta;
use std::sync::Arc;

const NUMBER: &str = "4111111111111111";
const LABEL: &str = "Synthetic Visa";
const NEW_NAME: &str = "Synthetic Card Holder";

fn card() -> Card {
    let text = |value: &str| Zeroizing::new(value.to_owned());
    Card {
        name: text("Synthetic Cardholder"),
        number: text(NUMBER),
        month: text("09"),
        year: text("2031"),
        csc: text("123"),
    }
}

fn with(changes: &[(&str, &str)]) -> Card {
    let mut card = card();
    for (field, value) in changes {
        let place = match *field {
            "name" => &mut card.name,
            "number" => &mut card.number,
            "month" => &mut card.month,
            "year" => &mut card.year,
            "csc" => &mut card.csc,
            other => panic!("no field {other}"),
        };
        *place = Zeroizing::new((*value).to_owned());
    }
    card
}

fn destination() -> Value {
    json!({"title": LABEL, "group": "Web"})
}

fn begin(bench: &Bench) -> Value {
    bench.ask(json!({"action": "create-card", "card_protocol": 1, "metadata": destination()}))
}

fn begin_update(bench: &Bench) -> Value {
    let handle = found(bench)["handle"].clone();
    bench.ask(
        json!({"action": "update-card", "card_protocol": 1, "handle": handle, "metadata": destination()}),
    )
}

fn submit(bench: &Bench, prepared: &Value, card: &Card, title: Option<&str>, group: Option<&str>) -> Value {
    let handle = prepared["write_handle"].as_str().unwrap();
    bench.broker.writes.save_card(&bench.broker, handle, card, true, title, group)
}

fn status(bench: &Bench, prepared: &Value) -> Value {
    bench.ask(json!({"action": "write-status", "write_handle": prepared["write_handle"]}))
}

fn search(bench: &Bench) -> Vec<Value> {
    let found = bench.ask(json!({"action": "search-cards", "card_protocol": 1}));
    found["entries"].as_array().unwrap().clone()
}

fn found(bench: &Bench) -> Value {
    search(bench).remove(0)
}

fn bench_with_card() -> Bench {
    let bench = Bench::new();
    let prepared = begin(&bench);
    assert_eq!(submit(&bench, &prepared, &card(), None, None)["ok"], true);
    // The saved card has the time of the computer, so a change needs a later second.
    bench.wait(10.0);
    bench
}

fn edit(bench: &Bench, changes: Value) -> Value {
    let mut request = json!({"action": "edit-card", "card_protocol": 1, "card_edit_protocol": 1,
                             "handle": found(bench)["handle"], "metadata": destination(), "name": NEW_NAME});
    request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    bench.ask(request)
}

#[test]
fn the_checks_name_each_wrong_field() {
    use Brand::*;
    const FULL_WIDTH: &str =
        "\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}\u{ff14}";
    type Case<'a> = (&'a [(&'a str, &'a str)], Option<Brand>, &'a [(&'a str, &'a str)]);
    let cases: [Case; 35] = [
        (&[], Some(Visa), &[]),
        (&[("number", "4111 1111-1111 1111")], Some(Visa), &[]),
        (&[("number", "4222222222222")], Some(Visa), &[]),
        (&[("number", "4111111111111112")], Some(Visa), &[("number", "number_checksum")]),
        (&[("number", "411111111111111")], Some(Visa), &[("number", "number_visa")]),
        (&[("number", "5555555555554444")], Some(Mastercard), &[]),
        (&[("number", "2223003122003222")], Some(Mastercard), &[]),
        (&[("number", "555555555555444")], Some(Mastercard), &[("number", "number_mastercard")]),
        (&[("number", "378282246310005"), ("csc", "1234")], Some(Amex), &[]),
        (&[("number", "378282246310005")], Some(Amex), &[("csc", "csc_amex")]),
        (&[("number", "3782822463100050"), ("csc", "1234")], Some(Amex), &[("number", "number_amex")]),
        (&[("number", "6011111111111117")], Some(Other), &[]),
        (&[("number", "6011111111111117"), ("csc", "1234")], Some(Other), &[]),
        (&[("number", "60111111111")], Some(Other), &[("number", "number_other")]),
        (&[("number", "")], None, &[("number", "number_empty")]),
        (&[("number", "4111x11111111111")], None, &[("number", "number_digits")]),
        (&[("number", FULL_WIDTH)], None, &[("number", "number_digits")]),
        (&[("csc", "12")], Some(Visa), &[("csc", "csc_visa")]),
        (&[("csc", "1234")], Some(Visa), &[("csc", "csc_visa")]),
        (&[("csc", "12a")], Some(Visa), &[("csc", "csc_visa")]),
        (&[("number", "5555555555554444"), ("csc", "1234")], Some(Mastercard), &[("csc", "csc_mastercard")]),
        (&[("number", "6011111111111117"), ("csc", "12")], Some(Other), &[("csc", "csc_other")]),
        (&[("csc", "")], Some(Visa), &[]),
        (&[("month", "13")], Some(Visa), &[("month", "month")]),
        (&[("month", "9")], Some(Visa), &[("month", "month")]),
        (&[("month", "00")], Some(Visa), &[("month", "month")]),
        (&[("year", "31")], Some(Visa), &[("year", "year")]),
        (&[("year", "1931")], Some(Visa), &[("year", "year")]),
        (&[("month", "10"), ("year", "2026")], Some(Visa), &[("month", "expiry")]),
        (&[("month", "11"), ("year", "2026")], Some(Visa), &[]),
        (&[("month", "01"), ("year", "2025")], Some(Visa), &[("month", "expiry")]),
        (&[("name", "")], Some(Visa), &[("name", "name")]),
        (&[("name", "   ")], Some(Visa), &[("name", "name")]),
        (&[("name", "bad\tname")], Some(Visa), &[("name", "unsupported")]),
        (
            &[("number", ""), ("month", ""), ("year", ""), ("name", "")],
            None,
            &[("name", "name"), ("number", "number_empty"), ("month", "month"), ("year", "year")],
        ),
    ];
    for (changes, brand, errors) in cases {
        let message = |key| MESSAGES.iter().find(|(name, _)| *name == key).unwrap().1;
        let errors: Vec<_> = errors.iter().map(|(field, key)| (*field, message(*key))).collect();
        assert_eq!(problems(&with(changes), (2026, 11)), (brand, errors), "{changes:?}");
    }
}

#[test]
fn a_new_card_is_checked_with_the_month_of_the_latest_time_zone() {
    let time = |text: &str| chrono::DateTime::parse_from_rfc3339(text).unwrap().timestamp() as f64;
    let now = time("2026-11-20T12:00:00Z");
    assert!(check_new(&card(), now) == Ok(card()));
    for changes in [
        &[("number", "411111111111111")][..],
        &[("number", "378282246310005")],
        &[("month", "10"), ("year", "2026")],
        &[("number", "4111111111111112")],
        &[("name", &"x".repeat(129))],
    ] {
        let Err(Failure::Refused(message)) = check_new(&with(changes), now) else { panic!("{changes:?}") };
        assert!(MESSAGES.iter().any(|(_, known)| *known == message));
    }
    // 1 December 05:00 UTC is still 30 November in UTC-12.
    let november = with(&[("month", "11"), ("year", "2026")]);
    assert!(check_new(&november, time("2026-12-01T05:00:00Z")).is_ok());
    assert!(check_new(&november, time("2026-12-01T13:00:00Z")).is_err());
    // A stored card stays readable after its end, and with a code that the strict rules refuse.
    for stored in [with(&[("year", "2020")]), with(&[("number", "378282246310005")])] {
        assert!(validate(&stored) == Ok(stored));
    }
    assert_eq!(format!("{:?}", card()), "Card");
}

#[test]
fn a_destination_has_a_plain_title_and_a_group() {
    let check = |title: &str| {
        let values = [("title", title), ("group", "")].map(|(key, value)| (key.into(), value.into()));
        check_destination(Some(values.into_iter().collect()))
    };
    for title in ["", "   ", "bad\ttitle", &"x".repeat(4097)] {
        assert!(check(title).is_err());
    }
    assert_eq!(
        check("The \"personal\" card of O'Brien").unwrap()["title"],
        "The \"personal\" card of O'Brien"
    );
    assert!(check_destination(None).is_err());
}

#[test]
fn a_saved_card_is_protected_and_only_its_metadata_is_shown() {
    let bench = Bench::new();
    let prepared = begin(&bench);
    let spaced = with(&[("number", "4111 1111-1111 1111")]);
    let answer = submit(&bench, &prepared, &spaced, Some("Travel \"card\""), Some(""));
    assert_eq!(
        answer,
        json!({"ok": true, "state": "saved", "reason": "saved", "title": "Travel \"card\"", "group": ""})
    );
    assert_eq!(
        status(&bench, &prepared),
        json!({"ok": true, "state": "saved", "title": "Travel \"card\"", "group": ""})
    );
    let vault = bench.saved();
    let [entry] = titled(&vault, "Travel \"card\"")[..] else { panic!("one card") };
    assert!(read_card(&vault, entry) == Ok(card()));
    assert_eq!(protected_fields(&vault, entry), Some([true; 5]));
    let mut shown = found(&bench);
    shown.as_object_mut().unwrap().remove("handle");
    assert_eq!(shown, json!({"title": "Travel \"card\"", "group": "", "brand": "visa", "last_four": "1111"}));
    let logins = bench.ask(json!({"action": "search", "query": ""}));
    assert_eq!(logins["entries"].as_array().unwrap().len(), 1);
    assert_eq!(submit(&bench, &prepared, &card(), None, None)["reason"], "expired");
}

#[test]
fn a_mistake_keeps_the_page_open_and_the_vault_unchanged() {
    let bench = bench_with_card();
    let before = bench.bytes();
    let (create, update) = (begin(&bench), begin_update(&bench));
    let save = |prepared: &Value, card: &Card, title: Option<&str>, group: Option<&str>| {
        let answer = submit(&bench, prepared, card, title, group);
        assert_eq!(answer["reason"], "rejected");
        assert_eq!(status(&bench, prepared), json!({"ok": true, "state": "pending"}));
        assert!(!answer.to_string().contains(NUMBER));
        answer["error"].as_str().unwrap().to_owned()
    };
    let title = "Enter a title without control characters, up to 4096 bytes.";
    assert_eq!(save(&create, &card(), Some("  "), None), title);
    assert_eq!(save(&create, &card(), Some("bad\ttitle"), None), title);
    assert_eq!(save(&create, &card(), Some("New"), Some("Missing")), "Choose a group from the list.");
    let taken = "A card with this title already exists in this group. Choose another title.";
    assert_eq!(save(&create, &card(), None, None), taken);
    let expired = with(&[("month", "01"), ("year", "2020")]);
    assert_eq!(
        save(&create, &expired, Some("New"), None),
        "This card has expired. Check the expiry month and year."
    );
    assert_eq!(save(&update, &card(), None, Some("")), "An updated card stays in its current group.");
    let handle = create["write_handle"].as_str().unwrap();
    let unconfirmed = bench.broker.writes.save_card(&bench.broker, handle, &card(), false, None, None);
    assert_eq!(unconfirmed["error"], "Confirm this card and destination before saving.");
    assert_eq!(bench.bytes(), before);
    assert_eq!(submit(&bench, &create, &card(), Some("New"), None)["ok"], true);
    // The save made the other page stale.
    assert_eq!(status(&bench, &update)["state"], "failed");
    assert_eq!(submit(&bench, &update, &card(), None, None)["reason"], "expired");
}

#[test]
fn an_update_keeps_the_earlier_details_in_the_history() {
    let bench = bench_with_card();
    let prepared = begin_update(&bench);
    let details = with(&[("number", "5555555555554444"), ("csc", "456"), ("year", "2032")]);
    assert_eq!(submit(&bench, &prepared, &details, Some("Renamed"), None)["title"], "Renamed");
    let vault = bench.saved();
    let [entry] = titled(&vault, "Renamed")[..] else { panic!("one card") };
    assert!(read_card(&vault, entry) == Ok(details));
    let history = entry.history(&vault);
    assert_eq!(history.len(), 1);
    assert!(read_card(&vault, history[0]) == Ok(card()) && history[0].title(&vault) == Some(LABEL));
    assert!(entries::modified(&vault, entry) > entries::modified(&vault, history[0]));
    assert_eq!(found(&bench)["brand"], "mastercard");
}

#[test]
fn a_save_that_started_is_the_only_one() {
    let bench = bench_with_card();
    // A version from the future refuses the save after it started.
    bench.change_open(|vault| {
        let entry = titled(vault, LABEL)[0];
        let later = entries::modified(vault, entry).unwrap() + TimeDelta::days(1);
        entries::set_modified(vault, entry, later);
    });
    let (before, prepared) = (bench.bytes(), begin_update(&bench));
    let answer = submit(&bench, &prepared, &card(), None, None);
    assert_eq!(
        answer,
        json!({"ok": false, "reason": "failed", "error": "The card save could not be confirmed. Ask for a new \
               card page, and check the saved cards before you save this card again."})
    );
    assert_eq!(
        status(&bench, &prepared),
        json!({"ok": true, "state": "failed", "error": "card save failed; vault update not confirmed"})
    );
    assert_eq!(submit(&bench, &prepared, &card(), None, None)["reason"], "expired");
    assert_eq!(bench.bytes(), before);
    // The same version refuses a change of the name, with its cause.
    let error = "entry or history is future-dated; synchronize the clock before updating the entry";
    assert_eq!(edit(&bench, json!({})), refused(error));
    let prepared = begin_update(&bench);
    bench.broker.writes.update(prepared["write_handle"].as_str().unwrap(), |write| write.revision += 1);
    let answer = submit(&bench, &prepared, &card(), None, None);
    assert_eq!(
        answer,
        json!({"ok": false, "reason": "stale", "error": "The vault changed after this page opened, so the card \
               was not saved. Ask for a new card page."})
    );
    let gone = bench.broker.writes.save_card(&bench.broker, "gone", &card(), true, None, None);
    let error = "This card page has expired or is no longer valid. Ask for a new card page.";
    assert_eq!(gone, json!({"ok": false, "reason": "expired", "error": error}));
}

#[test]
fn a_file_that_another_program_changed_stays() {
    let bench = Bench::new();
    let prepared = begin(&bench);
    let mut other = bench.saved();
    let root = other.root_group().unwrap();
    other.add_entry(root, NewEntry { title: "External", ..Default::default() });
    std::fs::write(&bench.path, other.save(false).unwrap()).unwrap();
    let before = bench.bytes();
    assert_eq!(submit(&bench, &prepared, &card(), None, None)["reason"], "failed");
    assert_eq!(bench.bytes(), before);
}

#[test]
fn an_edit_changes_only_the_name() {
    let bench = bench_with_card();
    let answer = edit(&bench, json!({}));
    assert_eq!(
        answer,
        json!({"ok": true, "state": "saved", "title": LABEL, "group": "Web", "name_changed": true})
    );
    let vault = bench.saved();
    let entry = titled(&vault, LABEL)[0];
    assert!(read_card(&vault, entry) == Ok(with(&[("name", NEW_NAME)])));
    assert!(read_card(&vault, entry.history(&vault)[0]) == Ok(card()));
    assert_eq!(protected_fields(&vault, entry), Some([true; 5]));
}

#[test]
fn an_edit_refusal_uses_up_the_handle_and_repeats_no_name() {
    let bench = bench_with_card();
    let before = bench.bytes();
    let long = "x".repeat(129);
    for (changes, error) in [
        (json!({"metadata": {"title": "Other", "group": "Web"}}), EDIT_MISMATCH),
        (json!({"metadata": {"title": LABEL, "group": "Personal"}}), EDIT_MISMATCH),
        (json!({"metadata": {"title": LABEL}}), EDIT_REQUEST),
        (json!({"name": "bad\tname"}), NAME_UNSUPPORTED),
        (json!({"name": "zero\u{200b}width"}), NAME_UNSUPPORTED),
        (json!({"name": long}), NAME_UNSUPPORTED),
        (json!({"name": 7}), NAME_UNSUPPORTED),
        (json!({"name": "   "}), NAME_EMPTY),
        (json!({"name": *card().name}), EDIT_SAME),
        (json!({"number": NUMBER}), EDIT_REQUEST),
        (json!({"card_edit_protocol": 2}), EDIT_REQUEST),
        (json!({"card_protocol": true}), EDIT_REQUEST),
        (json!({"handle": "x"}), EDIT_HANDLE),
    ] {
        let handle = found(&bench)["handle"].clone();
        let mut request = json!({"handle": handle});
        request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
        assert_eq!(edit(&bench, request.clone()), refused(error), "{changes}");
        if changes.get("handle").is_none() {
            assert_eq!(edit(&bench, json!({"handle": handle})), refused(EDIT_HANDLE));
        }
    }
    let login = bench.ask(json!({"action": "search", "query": "Site"}))["entries"][0]["handle"].clone();
    assert_eq!(edit(&bench, json!({"handle": login})), refused(EDIT_MISMATCH));
    let handle = found(&bench)["handle"].clone();
    bench.wait(301.0);
    assert_eq!(edit(&bench, json!({"handle": handle})), refused(EDIT_HANDLE));
    bench.broker.writes.set_public_base(None);
    assert_eq!(edit(&bench, json!({})), refused(EDIT_UNAVAILABLE));
    assert_eq!(bench.bytes(), before);
}

#[test]
fn an_edit_that_cannot_be_saved_says_so() {
    let bench = bench_with_card();
    std::fs::write(&bench.path, bench.saved().save(false).unwrap()).unwrap();
    assert_eq!(edit(&bench, json!({})), refused(EDIT_UNAVAILABLE));
    // A damaged archive of earlier versions stops every save.
    let bench = bench_with_card();
    bench.change_open(|vault| {
        let root = vault.root_group().unwrap();
        let archive = vault.add_group(root, "archive");
        archive.set_uuid(vault, crate::versions::ARCHIVE_UUID);
        vault.add_entry(archive, NewEntry { title: "damaged", ..Default::default() });
    });
    let before = bench.bytes();
    assert_eq!(edit(&bench, json!({})), refused(EDIT_FAILED));
    // The card has a version of this second, and the clock stands still.
    let now = chrono::DateTime::from_timestamp(bench.broker.wall_clock.now() as i64, 0).unwrap();
    bench.change_open(|vault| entries::set_modified(vault, titled(vault, LABEL)[0], now));
    let error = "clock did not advance beyond the entry timestamp; retry the update later";
    assert_eq!(edit(&bench, json!({})), refused(error));
    // The time is beyond the years that the vault format can hold.
    bench.wait(1e15);
    assert_eq!(edit(&bench, json!({})), refused("invalid write clock; entry not saved"));
    assert_eq!(bench.bytes(), before);
}

#[test]
fn an_edit_respects_the_form_of_a_card_from_another_client() {
    let bench = bench_with_card();
    bench.change(|vault| {
        titled(vault, LABEL)[0].remove_field(vault, FIELDS[4]);
    });
    assert_eq!(edit(&bench, json!({}))["ok"], true);
    let vault = bench.saved();
    assert!(!titled(&vault, LABEL)[0].has_field(&vault, FIELDS[4]));
    bench.wait(10.0);
    bench.change(|vault| titled(vault, LABEL)[0].set_field(vault, FIELDS[2], "09", Some(false)));
    let before = bench.bytes();
    assert_eq!(edit(&bench, json!({"name": "Third"})), refused(INVALID_RECORD));
    assert_eq!(bench.bytes(), before);
}

#[test]
fn a_locked_or_damaged_record_shows_nothing() {
    let bench = bench_with_card();
    let handle = found(&bench)["handle"].clone();
    bench.change_open(|vault| titled(vault, LABEL)[0].set_field(vault, CARD, "", Some(false)));
    assert!(search(&bench).is_empty());
    let logins = bench.ask(json!({"action": "search", "query": LABEL}));
    assert_eq!(logins["entries"], json!([]));
    bench.broker.lock();
    assert_eq!(edit_locked(&bench, handle), refused("vault locked"));
}

fn edit_locked(bench: &Bench, handle: Value) -> Value {
    bench.ask(json!({"action": "edit-card", "handle": handle}))
}

#[test]
fn a_search_beyond_the_response_budget_gives_no_handles() {
    let bench = Bench::new();
    bench.change_open(|vault| {
        let root = vault.root_group().unwrap();
        for number in 0..20 {
            let title = format!("{number} {}", "é".repeat(2000));
            let entry = vault.add_entry(root, NewEntry { title: &title, ..Default::default() });
            entry.set_field(vault, CARD, "v1", Some(false));
            for (key, value) in FIELDS.into_iter().zip(card().details()) {
                entry.set_field(vault, key, value, Some(true));
            }
        }
    });
    assert_eq!(bench.ask(json!({"action": "search-cards", "card_protocol": 1})), refused(REFUSED));
    let one = bench.ask(json!({"action": "search-cards", "card_protocol": 1, "query": "19 É"}));
    assert_eq!(one["entries"].as_array().unwrap().len(), 1);
}

fn fill(bench: &Bench, changes: Value) -> Value {
    let mut request = json!({"action": "fill-card", "card_protocol": 1, "handle": found(bench)["handle"],
                             "target": "{\"field\": \"cc-number\"}", "field": "cc-number",
                             "start_deadline": bench.broker.clock.now() + 3.0});
    request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    bench.ask(request)
}

#[test]
fn a_fill_delivers_one_detail_in_the_asked_form() {
    let bench = bench_with_card();
    let targets = RecordingTargets::default();
    bench.broker.cards.targets.set(Arc::new(targets.clone()));
    for (changes, delivered) in [
        (json!({}), Some(NUMBER)),
        (json!({"format": null}), Some(NUMBER)),
        (json!({"field": "cc-name"}), Some("Synthetic Cardholder")),
        (json!({"field": "cc-csc"}), Some("123")),
        (json!({"field": "cc-exp-month"}), Some("09")),
        (json!({"field": "cc-exp", "format": "MM/YY"}), Some("09/31")),
        (json!({"field": "cc-exp", "format": "MM/YYYY"}), Some("09/2031")),
        (json!({"field": "cc-exp-year", "format": "YY"}), Some("31")),
        (json!({"field": "cc-exp-year", "format": "YYYY"}), Some("2031")),
        (json!({"field": "cc-exp"}), None),
        (json!({"field": "cc-exp-year", "format": "MM/YY"}), None),
        (json!({"field": "cc-number", "format": "YY"}), None),
        (json!({"field": "cc-number", "format": ["YY"]}), None),
        (json!({"field": "tel"}), None),
        (json!({"field": null}), None),
        (json!({"handle": "x"}), None),
        (json!({"card_protocol": 2}), None),
        (json!({"more": 1}), None),
        (json!({"start_deadline": 1000.0}), None),
        (json!({"start_deadline": bench.broker.clock.now() + 4.5}), None),
        (json!({"start_deadline": true}), None),
    ] {
        let answer = fill(&bench, changes.clone());
        let found: Vec<_> = targets.delivered.lock().drain(..).map(|(_, value, _)| value).collect();
        assert_eq!(found, delivered.into_iter().collect::<Vec<_>>(), "{changes}");
        assert_eq!(std::mem::take(&mut *targets.closed.lock()), 1);
        if delivered.is_none() {
            assert_eq!(answer, failure("card", false));
        }
        assert!(!answer.to_string().contains(NUMBER));
    }
    // A target that is not known uses up the handle too.
    let handle = found(&bench)["handle"].clone();
    assert_eq!(fill(&bench, json!({"handle": handle, "target": "gone"})), failure("card", false));
    assert_eq!(fill(&bench, json!({"handle": handle})), failure("card", false));
    assert!(targets.delivered.lock().is_empty());
}

#[test]
fn a_fill_refuses_an_expired_or_incomplete_card_and_a_late_start() {
    let bench = bench_with_card();
    let targets = RecordingTargets::default();
    bench.broker.cards.targets.set(Arc::new(targets.clone()));
    bench.change_open(|vault| titled(vault, LABEL)[0].set_field(vault, FIELDS[4], "", Some(true)));
    assert_eq!(fill(&bench, json!({"field": "cc-csc"})), failure("card", false));
    bench.change_open(|vault| titled(vault, LABEL)[0].set_field(vault, FIELDS[3], "2020", Some(true)));
    assert_eq!(fill(&bench, json!({})), failure("card", false));
    bench.change_open(|vault| titled(vault, LABEL)[0].set_field(vault, FIELDS[3], "2031", Some(true)));
    // The pin asks again just before the value goes out.
    let bench = Arc::new(bench);
    let later = Arc::downgrade(&bench);
    *targets.delay.lock() = Some(Box::new(move || later.upgrade().unwrap().wait(3.0)));
    assert_eq!(fill(&bench, json!({}))["error"], "too late");
    *targets.delay.lock() = None;
    let request = json!({"action": "fill-card", "card_protocol": 1, "handle": found(&bench)["handle"],
                         "target": "{\"field\": \"cc-number\"}", "field": "cc-number",
                         "start_deadline": bench.broker.clock.now() + 3.0});
    let gone = bench.broker.dispatch(request.as_object().unwrap(), Some(&|| false));
    assert_eq!(gone["error"], "too late");
    assert!(targets.delivered.lock().is_empty());
}

#[test]
fn a_refused_pin_names_its_reason() {
    let bench = Bench::new();
    let pin = |selector: &str, protocol: i64| {
        bench.ask(json!({"action": "pin-card-target", "card_protocol": protocol, "selector": selector}))
    };
    assert_eq!(pin("field", 1), failure("card", false));
    bench.broker.cards.targets.set(Arc::new(RecordingTargets::default()));
    assert_eq!(pin("field", 1)["target"], "t");
    assert_eq!(pin("field", 2), failure("card", false));
    assert_eq!(pin("slot", 1), refused("browser slot invalid"));
    assert_eq!(pin("covered", 1), crate::reasons::refusal("field-covered", "card fill"));
    assert_eq!(pin("other", 1), failure("card", false));
    assert_eq!(failure("card", true)["error"], "card fill outcome uncertain; do not retry automatically");
}

#[test]
fn requests_with_card_details_or_a_wrong_protocol_are_refused() {
    let bench = Bench::new();
    for changes in [
        json!({"card_protocol": true}),
        json!({"card_protocol": 0}),
        json!({"password": "secret"}),
        json!({"number": NUMBER}),
        json!({"valid_minutes": 31}),
        json!({"metadata": {"title": LABEL, "group": "Missing"}}),
        json!({"action": "update-card"}),
        json!({"action": "search-cards", "query": "x".repeat(501)}),
    ] {
        let mut request = json!({"action": "create-card", "card_protocol": 1, "metadata": destination()});
        request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
        assert_eq!(bench.ask(request), refused(REFUSED), "{changes}");
    }
}

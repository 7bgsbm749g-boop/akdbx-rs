//! The active record after a merge that preserves each version, and the refusal of a wrong one.

use super::*;
use crate::selection::{modification_time, time_value, verify};

const PRESERVE: [(&str, bool); 2] = [("refresh_target", true), ("preserve_conflicts", true)];

fn preserve(options: Value) -> Value {
    let mut request: Value =
        PRESERVE.into_iter().map(|(key, value)| (key.to_owned(), json!(value))).collect::<Object>().into();
    extend(&mut request, options);
    request
}

const STYLES: [&str; 32] = [
    "unprotected-password",
    "protect-notes",
    "protect-all",
    "missing-password",
    "empty-protected-password",
    "protect-in-memory",
    "custom-protected",
    "custom-unprotected",
    "quality-true",
    "quality-false",
    "previous-null",
    "custom-data",
    "custom-data-timed",
    "knownbad-true",
    "knownbad-false",
    "tags",
    "tags-unicode",
    "icon-numeric",
    "null-custom-icon",
    "autotype",
    "autotype-associations",
    "expiry-year1",
    "expiry-year9999",
    "expired",
    "creation-non-epoch",
    "iso-times",
    "iso-offset-times",
    "iso-fractional-times",
    "missing-statistics",
    "autotype-numeric",
    "custom-reserved-name",
    "knownbad-uppercase",
];

/// Write one entry as some client writes it.
pub(super) fn style(vault: &mut Vault, style: &str) -> Entry {
    let shared = entry(vault, "Shared");
    let node = shared.0;
    let auto = vault.doc().child(node, "AutoType").unwrap();
    let stamp = vault.encode_time(day(0));
    match style {
        "unprotected-password" | "protect-in-memory" => {
            let value = value_node(vault, shared, "Password");
            vault.doc_mut().set_attribute(value, "Protected", "False");
            if style == "protect-in-memory" {
                vault.doc_mut().set_attribute(value, "ProtectInMemory", "True");
            }
        }
        "protect-notes" | "protect-all" => {
            let meta = meta(vault);
            let protection = put(vault, meta, "MemoryProtection", "");
            let all = ["ProtectNotes", "ProtectTitle", "ProtectUserName", "ProtectPassword", "ProtectURL"];
            for flag in &all[..if style == "protect-all" { 5 } else { 1 }] {
                put(vault, protection, flag, "True");
            }
        }
        "missing-password" => assert!(shared.remove_field(vault, "Password")),
        "empty-protected-password" => shared.set_field(vault, "Password", "", None),
        "custom-protected" | "custom-unprotected" => {
            let protect = Some(style == "custom-protected");
            shared.set_field(vault, "synthetic custom field", "  synthetic value \u{1f98a} !\t\n ", protect);
        }
        "quality-true" => drop(put(vault, node, "QualityCheck", "True")),
        "quality-false" => drop(put(vault, node, "QualityCheck", "False")),
        "previous-null" => drop(put(vault, node, "PreviousParentGroup", &null_uuid())),
        "custom-data" => add_item(vault, node, "synthetic key", "synthetic value", None),
        "custom-data-timed" => add_item(vault, node, "synthetic key", "synthetic value", Some(&stamp)),
        "knownbad-true" => add_item(vault, node, "KnownBad", "true", Some(&stamp)),
        "knownbad-uppercase" => add_item(vault, node, "KnownBad", "True", Some(&stamp)),
        "knownbad-false" => add_item(vault, node, "KnownBad", "false", Some(&stamp)),
        "custom-reserved-name" => {
            shared.set_field(vault, "_LAST_MODIFIED", "synthetic ordinary field value", Some(true));
        }
        "tags" => drop(put(vault, node, "Tags", " tag1,tag2;tag1 ")),
        "tags-unicode" => {
            put(vault, node, "Tags", "\u{a0}\u{1f98a},\u{e9};e\u{301}\u{2003};z\t\u{1f98a}");
        }
        "icon-numeric" => drop(put(vault, node, "IconID", "0001")),
        "null-custom-icon" => drop(put(vault, node, "CustomIconUUID", &null_uuid())),
        "autotype" => {
            put(vault, auto, "Enabled", "False");
            put(vault, auto, "DefaultSequence", "{USERNAME}{TAB}{PASSWORD}");
        }
        "autotype-numeric" => drop(put(vault, auto, "DataTransferObfuscation", "0001")),
        "autotype-associations" => {
            for title in ["synthetic first window", "synthetic second window"] {
                let doc = vault.doc_mut();
                let association = doc.add(auto, "Association", None);
                doc.add(association, "Window", Some(title));
                doc.add(association, "KeystrokeSequence", Some("{PASSWORD}{ENTER}"));
            }
        }
        "expiry-year1" | "expiry-year9999" => {
            let year = if style == "expiry-year1" { 1 } else { 9999 };
            let time = Utc.with_ymd_and_hms(year, 1, 1, 0, 0, 0).unwrap();
            set_time(vault, node, "ExpiryTime", time);
        }
        "expired" => {
            let times = times(vault, node);
            put(vault, times, "Expires", "True");
            set_time(vault, node, "ExpiryTime", day(-70));
        }
        "creation-non-epoch" => {
            let time = Utc.with_ymd_and_hms(1997, 3, 27, 17, 14, 33).unwrap();
            set_time(vault, node, "CreationTime", time);
        }
        "iso-times" | "iso-offset-times" | "iso-fractional-times" => {
            let text = match style {
                "iso-times" => "2024-01-01T00:00:00+00:00",
                "iso-offset-times" => "2024-01-01T02:00:00+02:00",
                _ => "2024-01-01T00:00:00.123000+00:00",
            };
            let times = times(vault, node);
            for child in vault.doc().children(times).to_vec() {
                let tag = vault.doc().tag(child);
                if tag.ends_with("Time") || tag == "LocationChanged" {
                    vault.doc_mut().set_text(child, Some(text));
                }
            }
        }
        "missing-statistics" => {
            let times = times(vault, node);
            for name in ["LastAccessTime", "UsageCount"] {
                let child = vault.doc().child(times, name).unwrap();
                vault.doc_mut().discard(child);
            }
        }
        _ => panic!("unknown style {style}"),
    }
    shared
}

/// Two vaults that both changed the shared entry, with one more entry each.
fn branches(left: impl FnOnce(&mut Vault), right: impl FnOnce(&mut Vault)) -> Case {
    let case = Case::pair();
    case.change(&case.target, left);
    case.change_source(right);
    Case { open: Open::new(&case.target, MASTER, None), ..case }
}

/// The entry stays as it was, with every version, after a merge that changes nothing else of it.
fn assert_style_stays(name: &str) {
    let case = branches(
        |vault| {
            style(vault, name);
        },
        |vault| {
            let shared = entry(vault, "Shared").0;
            set_time(vault, shared, "LocationChanged", day(-1));
        },
    );
    let (before, incoming) = case.bytes();
    let (left, right) = (case.saved(), read(&case.source));
    let expected = versions::collect(&[&left, &right], true).unwrap();
    let checked = case.merge(preserve(json!({"check": true})));
    assert_eq!(state(&checked), "checked", "{name}: {checked:?}");
    assert_eq!(fs::read(&case.target).unwrap(), before);
    let result = case.merge(preserve(json!({})));
    assert_eq!(state(&result), "saved", "{name}: {result:?}");
    assert_eq!(result["active_verification"], "semantic-v1");
    assert_eq!(result["target_refreshed"], false);
    let saved = case.saved();
    assert_eq!(
        signature(&saved, entry(&saved, "Shared")),
        signature(&left, entry(&left, "Shared")),
        "{name}"
    );
    versions::verify(&saved, &expected).unwrap();
    assert_eq!(fs::read(&case.source).unwrap(), incoming);
    assert_eq!(fs::read(bundle(&result).join("target.kdbx")).unwrap(), before);
    assert!(ok(&case.merge(preserve(json!({})))));
    versions::verify(&case.saved(), &expected).unwrap();
}

#[test]
fn legitimate_metadata_stays_in_the_selected_record() {
    std::thread::scope(|scope| {
        for names in STYLES.chunks(8) {
            scope.spawn(move || names.iter().for_each(|name| assert_style_stays(name)));
        }
    });
}

fn set_password(vault: &mut Vault, password: &str, days: i64) {
    let shared = entry(vault, "Shared");
    shared.set_field(vault, "Password", password, None);
    set_time(vault, shared.0, "LastModificationTime", day(days));
}

#[test]
fn the_location_does_not_follow_the_value() {
    for (days, expected) in [(1, "chosen"), (2, "chosen"), (3, "remote")] {
        let case = branches(
            |vault| set_password(vault, "chosen", 2),
            |vault| {
                set_password(vault, "remote", days);
                let root = vault.root_group().unwrap();
                let place = vault.add_group(root, "synthetic location");
                let shared = entry(vault, "Shared").0;
                move_to(vault, shared, place, 4);
            },
        );
        let ledger = versions::collect(&[&case.saved(), &read(&case.source)], true).unwrap();
        let result = case.merge(preserve(json!({})));
        assert!(ok(&result), "{result:?}");
        let vault = case.open.vault();
        let shared = entry(&vault, "Shared");
        assert_eq!(shared.parent(&vault), find_group(&vault, "synthetic location"));
        assert_eq!(shared.password(&vault), Some(expected));
        assert_eq!(time_value(&vault, shared.0, "LocationChanged").unwrap(), day(4));
        assert_eq!(modification_time(&vault, shared.0).unwrap(), day(days.max(2)));
        versions::verify(&case.saved(), &ledger).unwrap();
    }
}

fn corrupt(vault: &mut Vault, change: &str) {
    let shared = entry(vault, "Shared");
    let node = shared.0;
    let root = vault.root_group().unwrap();
    match change {
        "missing" => shared.delete(vault),
        "unexpected" => drop(add(vault, root, "synthetic unexpected")),
        "password" => shared.set_field(vault, "Password", "synthetic incorrect active secret", None),
        "username" => shared.set_field(vault, "UserName", "synthetic incorrect user", None),
        "custom" => shared.set_field(vault, "synthetic private field", "incorrect", Some(true)),
        "custom-empty" => shared.set_field(vault, "synthetic empty private field", "", None),
        "attachment" | "attachment-name" => {
            let binary = vault.doc().child(node, "Binary").unwrap();
            vault.doc_mut().discard(binary);
            let name = if change == "attachment" { "original.bin" } else { "wrong name" };
            attach(
                vault,
                shared,
                name,
                if change == "attachment" { b"incorrect" } else { b"synthetic original" },
            );
        }
        "mtime" => set_time(vault, node, "LastModificationTime", day(1)),
        "ctime" => set_time(vault, node, "CreationTime", day(1)),
        "expires" => {
            let times = times(vault, node);
            put(vault, times, "Expires", "False");
        }
        "expiry" => set_time(vault, node, "ExpiryTime", day(1001)),
        "location" => vault.doc_mut().append(root.0, node),
        "location-time" => set_time(vault, node, "LocationChanged", day(9)),
        "previous" => drop(put(vault, node, "PreviousParentGroup", &random_uuid())),
        "protection" => {
            let value = value_node(vault, shared, "Password");
            vault.doc_mut().set_attribute(value, "Protected", "False");
        }
        "autotype" => {
            let auto = vault.doc().child(node, "AutoType").unwrap();
            put(vault, auto, "DefaultSequence", "{PASSWORD}");
        }
        "tags" => drop(put(vault, node, "Tags", "synthetic incorrect tag")),
        "quality" => drop(put(vault, node, "QualityCheck", "False")),
        "custom-data" => {
            let item = find_item(vault, node, "synthetic key");
            put(vault, item, "Value", "incorrect");
        }
        "reserved-custom" => shared.set_field(vault, "_LAST_MODIFIED", "incorrect", Some(true)),
        "duplicate" => {
            let copy = add(vault, root, "synthetic duplicate");
            let uuid = shared.uuid(vault).unwrap();
            copy.set_uuid(vault, uuid);
        }
        _ => panic!("unknown change {change}"),
    }
}

#[test]
fn a_wrong_active_record_is_refused_with_private_categories() {
    for (change, category) in [
        ("missing", "missing_entry"),
        ("unexpected", "unexpected_entry"),
        ("password", "standard_fields"),
        ("username", "standard_fields"),
        ("custom", "custom_fields"),
        ("custom-empty", "custom_fields"),
        ("attachment", "attachments"),
        ("attachment-name", "attachments"),
        ("mtime", "modification_time"),
        ("ctime", "times_metadata"),
        ("expires", "times_metadata"),
        ("expiry", "times_metadata"),
        ("location", "location"),
        ("location-time", "location"),
        ("previous", "location"),
        ("protection", "field_protection"),
        ("autotype", "entry_metadata"),
        ("tags", "entry_metadata"),
        ("quality", "entry_metadata"),
        ("custom-data", "custom_data"),
        ("reserved-custom", "custom_fields"),
        ("duplicate", "duplicate_entry"),
    ] {
        let case = branches(
            |vault| {
                let shared = entry(vault, "Shared");
                shared.set_field(vault, "synthetic private field", "synthetic custom secret", Some(true));
                shared.set_field(vault, "_LAST_MODIFIED", "synthetic ordinary secret", Some(true));
                attach(vault, shared, "original.bin", b"synthetic original");
                let times = times(vault, shared.0);
                put(vault, times, "Expires", "True");
                set_time(vault, shared.0, "ExpiryTime", day(1000));
                add_item(vault, shared.0, "synthetic key", "synthetic value", None);
            },
            |_| (),
        );
        let before = case.bytes();
        let folder = case.target.parent().unwrap().to_owned();
        case.open.fail_at(move |point| {
            if point == "merged" {
                let path = only_bundle(&folder).join("candidate.kdbx");
                let mut vault = read(&path);
                corrupt(&mut vault, change);
                save(&path, &mut vault);
            }
            Ok(())
        });
        let result = case.merge(preserve(json!({})));
        assert_eq!(state(&result), "failed", "{change}");
        assert_eq!(diagnostics(&result)[category], 1, "{change}: {result:?}");
        assert_eq!(case.bytes(), before);
        let status = case.open.status(result["operation_id"].as_str().unwrap());
        assert_eq!(diagnostics(&status), diagnostics(&result));
        assert_private(&status);
        let text = json::compact(&Value::Object(status));
        for private in ["synthetic private field", "synthetic custom secret", "original.bin", "incorrect"] {
            assert!(!text.contains(private));
        }
    }
}

#[test]
fn an_unsupported_record_has_a_fixed_reason() {
    for change in ["unknown", "missing-creation", "invalid-time", "invalid-history-time"] {
        let case = branches(
            |vault| {
                let shared = entry(vault, "Shared");
                let mut record = shared.0;
                if change == "unknown" {
                    vault.doc_mut().add(record, "SyntheticPrivateName", Some("synthetic extension secret"));
                    return;
                }
                if change == "invalid-history-time" {
                    shared.save_history(vault);
                    record = shared.history(vault)[0].0;
                }
                let times = times(vault, record);
                if change == "missing-creation" {
                    let child = vault.doc().child(times, "CreationTime").unwrap();
                    vault.doc_mut().discard(child);
                } else {
                    put(vault, times, "LastModificationTime", "synthetic invalid private value");
                }
            },
            |_| (),
        );
        let before = fs::read(&case.target).unwrap();
        let result = case.merge(json!({"preserve_conflicts": true}));
        if change == "unknown" {
            assert!(ok(&result), "{result:?}");
            let saved = case.saved();
            let text = entry(&saved, "Shared").child_text(&saved, "SyntheticPrivateName");
            assert_eq!(text, Some("synthetic extension secret"));
        } else {
            assert_eq!(diagnostics(&result), json!({"unsupported_times": 1}), "{change}");
            assert_eq!(fs::read(&case.target).unwrap(), before);
        }
        assert!(!json::compact(&Value::Object(result)).contains("yntheticPrivate"));
    }
}

#[test]
fn newer_history_does_not_become_active() {
    let case = branches(
        |vault| {
            set_password(vault, "synthetic future history", 20);
            entry(vault, "Shared").save_history(vault);
            set_password(vault, "synthetic actual active", 0);
        },
        |_| (),
    );
    let ledger = versions::collect(&[&case.saved(), &read(&case.source)], true).unwrap();
    let result = case.merge(preserve(json!({})));
    assert!(ok(&result), "{result:?}");
    let saved = case.saved();
    assert_eq!(entry(&saved, "Shared").password(&saved), Some("synthetic actual active"));
    versions::verify(&saved, &ledger).unwrap();
}

#[test]
fn another_root_group_becomes_the_root_of_the_vault() {
    let case = branches(
        |_| (),
        |vault| {
            let root = vault.root_group().unwrap();
            root.set_uuid(vault, uuid::Uuid::new_v4());
        },
    );
    let result = case.merge(json!({"preserve_conflicts": true}));
    assert!(ok(&result), "{result:?}");
    let saved = case.saved();
    assert_eq!(entry(&saved, "Right only").parent(&saved), saved.root_group());
}

#[test]
fn a_repeated_check_needs_the_same_active_records() {
    let vault = base(4);
    verify(&vault, &[&vault], true).unwrap();
    let mut other = vault.clone();
    corrupt(&mut other, "password");
    assert_eq!(
        verify(&other, &[&vault], true).unwrap_err().diagnostics_json(),
        Some(json!({"standard_fields": 1}))
    );
}

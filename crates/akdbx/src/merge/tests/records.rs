//! Which value, place, history and attachment of each record a whole merge keeps.

use super::*;

fn saved(case: &Case) -> Vault {
    let result = case.merge(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    case.saved()
}

/// The merge is refused and the vault stays as it was.
fn refused(case: &Case, options: Value) -> Object {
    let before = case.bytes();
    let result = case.merge(options);
    assert_eq!(state(&result), "failed", "{result:?}");
    assert_eq!(case.bytes(), before);
    result
}

fn add_icon(vault: &mut Vault, uuid: &str) {
    let meta = meta(vault);
    let doc = vault.doc_mut();
    let icons = doc.child(meta, "CustomIcons").unwrap_or_else(|| doc.add(meta, "CustomIcons", None));
    let icon = doc.add(icons, "Icon", None);
    doc.add(icon, "UUID", Some(uuid));
    doc.add(icon, "Data", Some(&encode64(b"synthetic icon")));
}

#[test]
fn the_newest_value_wins_and_the_older_one_becomes_history() {
    let icon = random_uuid();
    let case = Case::new(
        4,
        |vault| {
            revise(vault, "Shared", "synthetic-left-conflict", 1);
            let root = vault.root_group().unwrap();
            add(vault, root, "Left only");
        },
        |vault| {
            revise(vault, "Shared", "synthetic-right-conflict", 2);
            let shared = entry(vault, "Shared");
            shared.set_field(vault, "Synthetic field", "synthetic custom value", Some(true));
            attach(vault, shared, "synthetic.txt", b"synthetic merge attachment");
            add_icon(vault, &icon);
            put(vault, shared.0, "CustomIconUUID", &icon);
            let time = vault.encode_time(day(2));
            let settings = meta(vault);
            add_item(vault, settings, "synthetic-plugin", "synthetic plugin value", Some(&time));
            for node in [entry(vault, "Delete me").0, group(vault, "Delete empty group").0] {
                tombstone(vault, node, 3);
            }
            let node = entry(vault, "Edit after deletion").0;
            tombstone(vault, node, 3);
            let root = vault.root_group().unwrap();
            let place = vault.add_group(root, "New place");
            let moving = group(vault, "Synthetic group").0;
            move_to(vault, moving, place, 4);
        },
    );
    case.change(&case.target, |vault| revise(vault, "Edit after deletion", "synthetic-newer-edit", 5));
    let case = Case { open: Open::new(&case.target, MASTER, None), ..case };
    let vault = saved(&case);
    let shared = entry(&vault, "Shared");
    assert_eq!(shared.password(&vault), Some("synthetic-right-conflict"));
    let old = passwords(&vault, shared);
    assert!(old.contains(&"synthetic-left-conflict") && old.contains(&SECRET));
    assert_eq!(shared.field(&vault, "Synthetic field"), Some("synthetic custom value"));
    assert!(shared.is_protected(&vault, "Synthetic field"));
    assert_eq!(attachment(&vault, shared), b"synthetic merge attachment");
    assert_eq!(shared.child_text(&vault, "CustomIconUUID"), Some(&*icon));
    let doc = vault.doc();
    assert_eq!(doc.find_text(meta(&vault), "CustomIcons/Icon/UUID"), Some(&*icon));
    let item = find_item(&vault, meta(&vault), "synthetic-plugin");
    assert_eq!(doc.find_text(item, "Value"), Some("synthetic plugin value"));
    assert!(find_entry(&vault, "Delete me").is_none() && find_group(&vault, "Delete empty group").is_none());
    let revived = entry(&vault, "Edit after deletion");
    assert_eq!(revived.password(&vault), Some("synthetic-newer-edit"));
    assert!(doc.find_all(doc.root(), "Root/DeletedObjects/DeletedObject").len() >= 2);
    let moved = group(&vault, "Synthetic group");
    assert_eq!(moved.parent(&vault), find_group(&vault, "New place"));
    assert_eq!(doc.find_text(meta(&vault), "DatabaseName"), Some("Synthetic target metadata"));
    assert_eq!(state(&case.merge(json!({}))), "unchanged");
}

#[test]
fn different_values_of_one_second_are_refused() {
    let change = |password: &'static str| move |vault: &mut Vault| revise(vault, "Shared", password, 1);
    let case = Case::new(4, change("left"), change("right"));
    let result = refused(&case, json!({}));
    assert!(error(&result).contains("same-second"), "{result:?}");
    // With preserved versions the vault keeps its value and an archive has both.
    let result = case.merge(json!({"preserve_conflicts": true}));
    assert_eq!(state(&result), "saved", "{result:?}");
    let vault = case.saved();
    assert_eq!(entry(&vault, "Shared").password(&vault), Some("left"));
    assert_ne!(result["preserved_versions"], 0);
}

#[test]
fn a_limit_that_would_discard_history_is_refused() {
    let limit = |vault: &mut Vault| {
        let meta = meta(vault);
        put(vault, meta, "HistoryMaxItems", "0");
    };
    let case = Case::new(4, limit, |vault| {
        limit(vault);
        revise(vault, "Shared", "synthetic newer", 1);
    });
    let result = refused(&case, json!({}));
    assert!(error(&result).contains("discard entry history"), "{result:?}");
}

#[test]
fn both_formats_can_be_merged_into_each_other() {
    for (left, right) in [(3, 3), (3, 4), (4, 3)] {
        let mut target = base(left);
        let mut source = Vault::create(Some(MASTER), None, Cipher::Aes256, FAST, right).unwrap();
        let case = Case::from(
            &mut target,
            &mut source,
            |vault| {
                let shared = entry(vault, "Shared");
                attach(vault, shared, "left.bin", b"left bytes");
            },
            |vault| {
                let root = vault.root_group().unwrap();
                let added = add(vault, root, "Right only");
                // A part of a second, which only the older format has, would refuse the merge.
                for clock in [
                    "CreationTime",
                    "LastModificationTime",
                    "LastAccessTime",
                    "ExpiryTime",
                    "LocationChanged",
                ] {
                    set_time(vault, added.0, clock, day(0));
                }
                attach(vault, added, "right.bin", b"right bytes");
                attach(vault, added, "empty.bin", b"");
            },
        );
        let vault = saved(&case);
        assert_eq!(vault.version().0, left);
        assert_eq!(attachment(&vault, entry(&vault, "Shared")), b"left bytes");
        assert_eq!(attachment(&vault, entry(&vault, "Right only")), b"right bytes");
        if left == 3 {
            let hash = vault.doc().find_text(meta(&vault), "HeaderHash");
            assert!(hash.is_none_or(|hash| hash == encode64(&vault.header_hash())));
        }
        assert_eq!(state(&case.merge(json!({}))), "unchanged", "{left} {right}");
    }
}

#[test]
fn the_older_format_refuses_what_it_cannot_hold() {
    for change in [
        "group-tags",
        "group-parent",
        "entry-parent",
        "history-parent",
        "group-data",
        "entry-data",
        "capsule",
    ] {
        let mut source = Vault::create(Some(MASTER), None, Cipher::Aes256, FAST, 4).unwrap();
        let case = Case::from(
            &mut base(3),
            &mut source,
            |_| (),
            |vault| {
                let root = vault.root_group().unwrap();
                let place = vault.add_group(root, "Moved group");
                let moved = add(vault, place, "Moved entry");
                let parent = uuid_text(vault, root.0);
                match change {
                    "group-tags" => drop(put(vault, place.0, "Tags", "synthetic")),
                    "group-parent" => drop(put(vault, place.0, "PreviousParentGroup", &parent)),
                    "entry-parent" => drop(put(vault, moved.0, "PreviousParentGroup", &parent)),
                    "history-parent" => {
                        let field = put(vault, moved.0, "PreviousParentGroup", &parent);
                        moved.save_history(vault);
                        vault.doc_mut().discard(field);
                    }
                    "group-data" => add_item(vault, place.0, "plugin", "synthetic", None),
                    "entry-data" => add_item(vault, moved.0, "plugin", "synthetic", None),
                    _ => {}
                }
            },
        );
        refused(&case, json!({"preserve_conflicts": change == "capsule"}));
    }
}

#[test]
fn the_history_limit_counts_the_tags() {
    let tags: Vec<String> = (0..64).map(|number| format!("tag{number}")).collect();
    let joined = tags.join(";");
    let case = Case::new(
        4,
        |vault| {
            let shared = entry(vault, "Shared").0;
            put(vault, shared, "Tags", &joined);
            let doc = vault.doc();
            let texts = ["String/Key", "String/Value"].map(|path| doc.find_all(shared, path)).concat();
            let strings: usize = texts.iter().map(|node| doc.text(*node).unwrap_or("").len()).sum();
            let size = strings + tags.iter().map(String::len).sum::<usize>();
            let meta = meta(vault);
            put(vault, meta, "HistoryMaxSize", &size.to_string());
        },
        |vault| {
            let shared = entry(vault, "Shared");
            shared.set_field(vault, "Password", "synthetic revision", None);
            set_time(vault, shared.0, "LastModificationTime", day(1));
        },
    );
    let vault = saved(&case);
    let shared = entry(&vault, "Shared");
    assert_eq!(shared.history(&vault)[0].tags(&vault), tags);
}

fn dictionary(vault: &mut Vault, items: &[(&str, &str)]) {
    let meta = meta(vault);
    if let Some(container) = vault.doc().child(meta, "CustomData") {
        vault.doc_mut().discard(container);
    }
    for (key, value) in items {
        add_item(vault, meta, key, value, None);
    }
}

#[test]
fn the_clock_of_the_dictionary_alone_saves_nothing() {
    // The item has a clock of its own, so the clock of the dictionary says nothing about it.
    let timed = |vault: &mut Vault, clock: &str| {
        dictionary(vault, &[("_LAST_MODIFIED", clock)]);
        let (meta, time) = (meta(vault), vault.encode_time(day(0)));
        add_item(vault, meta, "key", "same", Some(&time));
    };
    for month in ["01", "03"] {
        let source = format!("2026-{month}-01T00:00:00Z");
        let case = Case::new(4, |vault| timed(vault, "2026-02-01T00:00:00Z"), |vault| timed(vault, &source));
        let before = case.bytes();
        assert_eq!(state(&case.merge(json!({}))), "unchanged");
        assert_eq!(case.bytes(), before);
    }
}

#[test]
fn an_imported_dictionary_clock_does_not_age_the_other_keys() {
    let case = Case::new(
        4,
        |vault| dictionary(vault, &[("_LAST_MODIFIED", "2026-01-01T00:00:00Z"), ("Retained", "original")]),
        |vault| {
            let slug = ("KPXC_RANDOM_SLUG", "synthetic source slug");
            dictionary(vault, &[slug, ("_LAST_MODIFIED", "2026-01-03T00:00:00Z"), ("Imported", "newest")]);
        },
    );
    let vault = saved(&case);
    let keys = vault.doc().find_all(meta(&vault), "CustomData/Item/Key");
    assert!(keys.iter().all(|key| vault.doc().text(*key) != Some("KPXC_RANDOM_SLUG")));
    case.change_source(|vault| {
        let clock = ("_LAST_MODIFIED", "2026-01-02T00:00:00Z");
        dictionary(vault, &[clock, ("Retained", "updated"), ("Imported", "older")]);
    });
    let vault = saved(&case);
    for (key, value) in [("Retained", "updated"), ("Imported", "newest")] {
        let item = find_item(&vault, meta(&vault), key);
        assert_eq!(vault.doc().find_text(item, "Value"), Some(value));
    }
}

#[test]
fn a_move_and_an_edit_of_one_entry_are_both_kept() {
    let case = Case::new(
        4,
        |vault| {
            vault.set_minor_version(0);
            let shared = entry(vault, "Shared");
            shared.set_field(vault, "Password", "synthetic local update", None);
            set_time(vault, shared.0, "LastModificationTime", day(1));
        },
        |vault| {
            vault.set_minor_version(0);
            let (shared, root) = (entry(vault, "Shared").0, vault.root_group().unwrap());
            move_to(vault, shared, root, 2);
        },
    );
    let vault = saved(&case);
    let shared = entry(&vault, "Shared");
    assert_eq!(shared.parent(&vault), vault.root_group());
    assert_eq!(shared.password(&vault), Some("synthetic local update"));
    assert_eq!(shared.time(&vault, "LocationChanged"), Some(day(2)));
    assert_eq!(vault.version(), (4, 1));
    let old = uuid_text(&vault, group(&vault, "Synthetic group").0);
    assert_eq!(shared.child_text(&vault, "PreviousParentGroup"), Some(&*old));
    assert_eq!(state(&case.merge(json!({}))), "unchanged");
    // An older copy receives the move and the edit.
    let other = case.folder.join("third.kdbx");
    save(&other, &mut {
        let mut third = read(&case.source);
        let (shared, place) = (entry(&third, "Shared").0, group(&third, "Synthetic group"));
        move_to(&mut third, shared, place, 0);
        third
    });
    let third = Open::new(&other, MASTER, None);
    let result = third.begin(case.merge_request(json!({"source": case.target.to_str()})));
    assert_eq!(state(&result), "saved", "{result:?}");
    let received = read(&other);
    let shared = entry(&received, "Shared");
    assert_eq!(shared.parent(&received), received.root_group());
    assert_eq!(shared.password(&received), Some("synthetic local update"));
    // A copy with a newer value but an older move changes only the value.
    case.change_source(|vault| {
        let root = vault.root_group().unwrap();
        let place = vault.add_group(root, "Intermediate");
        let shared = entry(vault, "Shared");
        move_to(vault, shared.0, place, 1);
        shared.set_field(vault, "Password", "third synthetic value", None);
        set_time(vault, shared.0, "LastModificationTime", day(3));
    });
    let vault = saved(&case);
    let shared = entry(&vault, "Shared");
    assert_eq!(shared.parent(&vault), vault.root_group());
    assert_eq!(shared.password(&vault), Some("third synthetic value"));
    assert_eq!(shared.time(&vault, "LocationChanged"), Some(day(2)));
}

#[test]
fn a_recycled_entry_stays_in_the_bin_or_the_merge_is_refused() {
    for (shared_bin, preserve) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut left = base(4);
        let mut right = left.clone();
        if shared_bin {
            left.recycle_bin_or_create().unwrap();
            right = left.clone();
        }
        let mut intermediate = String::new();
        let case = Case::from(
            &mut left,
            &mut right,
            |vault| {
                let shared = entry(vault, "Shared");
                shared.set_field(vault, "Password", "synthetic edit", None);
                set_time(vault, shared.0, "LastModificationTime", day(3));
            },
            |vault| {
                let root = vault.root_group().unwrap();
                let place = vault.add_group(root, "B");
                intermediate = uuid_text(vault, place.0);
                let bin = vault.recycle_bin_or_create().unwrap();
                let shared = entry(vault, "Shared").0;
                move_to(vault, shared, bin, 2);
                put(vault, shared, "PreviousParentGroup", &intermediate);
            },
        );
        let options = json!({"preserve_conflicts": preserve});
        if !shared_bin {
            assert!(error(&refused(&case, options)).contains("recycle bin"));
            continue;
        }
        let result = case.merge(options);
        assert!(ok(&result), "{result:?}");
        let vault = case.saved();
        let shared = entry(&vault, "Shared");
        assert_eq!(shared.parent(&vault), vault.recycle_bin());
        assert_eq!(shared.child_text(&vault, "PreviousParentGroup"), Some(&*intermediate));
        assert!(!versions::live_entries(&vault).contains(&shared));
    }
}

#[test]
fn a_newer_restore_survives_another_bin() {
    let case = Case::new(
        4,
        |vault| {
            vault.recycle_bin_or_create().unwrap();
            let (shared, root) = (entry(vault, "Shared").0, vault.root_group().unwrap());
            move_to(vault, shared, root, 2);
        },
        |vault| {
            let bin = vault.recycle_bin_or_create().unwrap();
            let shared = entry(vault, "Shared").0;
            move_to(vault, shared, bin, 1);
        },
    );
    let result = case.merge(json!({}));
    assert!(ok(&result), "{result:?}");
    let vault = case.saved();
    let shared = entry(&vault, "Shared");
    assert_eq!(shared.parent(&vault), vault.root_group());
    assert!(versions::live_entries(&vault).contains(&shared));
}

#[test]
fn an_entry_without_a_move_clock_can_be_merged() {
    let drop_clock = |vault: &mut Vault| {
        let times = times(vault, entry(vault, "Shared").0);
        let clock = vault.doc().child(times, "LocationChanged").unwrap();
        vault.doc_mut().discard(clock);
    };
    let case = Case::new(4, drop_clock, |vault| {
        drop_clock(vault);
        let shared = entry(vault, "Shared");
        shared.set_field(vault, "Title", "updated", None);
        set_time(vault, shared.0, "LastModificationTime", day(1));
    });
    assert!(find_entry(&saved(&case), "updated").is_some());
}

#[test]
fn attachments_of_the_older_format_use_their_own_numbers() {
    const DATA: [&[u8]; 3] = [b"first", b"second", b"third"];
    for (ids, missing, in_target) in [
        ([2, 0, 1], false, false),
        ([500, 23, 99], false, false),
        ([1, 1, 2], false, false),
        ([2, 0, 1], true, false),
        ([2, 0, 1], false, true),
        ([500, 23, 99], false, true),
    ] {
        let mut plain = base(3);
        let mut numbered = plain.clone();
        let root = numbered.root_group().unwrap();
        let record = add(&mut numbered, root, "Attachments");
        for (number, data) in DATA.into_iter().enumerate() {
            attach(&mut numbered, record, &format!("{number}.bin"), data);
        }
        record.save_history(&mut numbered);
        let doc = numbered.doc();
        let binaries = doc.find_all(doc.root(), "Meta/Binaries/Binary");
        let values =
            [doc.find_all(record.0, "Binary/Value"), doc.find_all(record.0, "History/Entry/Binary/Value")]
                .concat();
        let references: Vec<usize> =
            values.iter().map(|node| doc.attribute(*node, "Ref").unwrap().parse().unwrap()).collect();
        let doc = numbered.doc_mut();
        for (node, id) in binaries.into_iter().zip(ids) {
            doc.set_attribute(node, "ID", &id.to_string());
        }
        for (node, reference) in values.iter().zip(references) {
            doc.set_attribute(*node, "Ref", &ids[reference].to_string());
        }
        if missing {
            doc.set_attribute(values[0], "Ref", "7");
        }
        let incoming = |vault: &mut Vault| {
            let root = vault.root_group().unwrap();
            let added = add(vault, root, "Incoming");
            attach(vault, added, "new.bin", b"new bytes");
        };
        let case = if in_target {
            Case::from(&mut numbered, &mut plain, |_| (), incoming)
        } else {
            Case::from(&mut plain, &mut numbered, |_| (), |_| ())
        };
        if missing || ids == [1, 1, 2] {
            refused(&case, json!({}));
            continue;
        }
        let vault = saved(&case);
        let doc = vault.doc();
        let table: Vec<&str> = doc
            .find_all(doc.root(), "Meta/Binaries/Binary")
            .into_iter()
            .map(|node| doc.attribute(node, "ID").unwrap())
            .collect();
        assert_eq!(table, (0..table.len()).map(|number| number.to_string()).collect::<Vec<_>>());
        if in_target {
            assert_eq!(attachment(&vault, entry(&vault, "Incoming")), b"new bytes");
        }
        let active = entry(&vault, "Attachments");
        let pool = versions::binary_pool(&vault).unwrap();
        assert_eq!(active.history(&vault).len(), 1);
        for record in [active, active.history(&vault)[0]] {
            let data: Vec<&[u8]> =
                record.attachments(&vault).into_iter().map(|(_, number)| &*pool[&number.unwrap()]).collect();
            assert_eq!(data, DATA);
        }
    }
}

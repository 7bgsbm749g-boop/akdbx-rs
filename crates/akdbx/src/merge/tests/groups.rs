//! Group properties in an admission: which rewrites of other clients mean the same, and which are changes.

use super::*;
use crate::group_selection;
use crate::json::json;

const FRACTION: &str = "2024-01-01T00:00:00.123456+00:00";

/// Write a group as KeePassium 2.5.171 reads and writes it.
fn project_group(vault: &mut Vault, node: NodeId) {
    let major = vault.version().0;
    let doc = vault.doc();
    let text = |path: &str| doc.find_text(node, path).filter(|text| !text.is_empty());
    let mut fields: Vec<(&str, String)> = Vec::new();
    let optional = |tag| text(tag).filter(|value| *value != null_uuid()).map(str::to_owned);
    for (tag, default) in
        [("UUID", null_uuid()), ("Name", String::new()), ("Notes", String::new()), ("IconID", "48".into())]
    {
        fields.push((tag, text(tag).map_or(default, str::to_owned)));
    }
    fields.extend(optional("CustomIconUUID").map(|value| ("CustomIconUUID", value)));
    fields.push(("Times", String::new()));
    let times = [
        "CreationTime",
        "LastModificationTime",
        "LastAccessTime",
        "ExpiryTime",
        "Expires",
        "UsageCount",
        "LocationChanged",
    ]
    .map(|tag| {
        let value = text(&format!("Times/{tag}")).unwrap();
        let value = match tag {
            "Expires" => versions::boolean(value).to_owned(),
            "UsageCount" => value.to_owned(),
            _ => vault.encode_time(crate::selection::decode_time(Some(value), major).unwrap()),
        };
        (tag, value)
    });
    fields.push(("IsExpanded", text("IsExpanded").unwrap_or("True").to_owned()));
    fields.push(("DefaultAutoTypeSequence", text("DefaultAutoTypeSequence").unwrap_or("").to_owned()));
    for tag in ["EnableAutoType", "EnableSearching"] {
        let value = match text(tag).unwrap_or("null").to_lowercase().as_str() {
            "true" => "True",
            "false" => "False",
            _ => "null",
        };
        fields.push((tag, value.to_owned()));
    }
    fields.push(("LastTopVisibleEntry", text("LastTopVisibleEntry").map_or_else(null_uuid, str::to_owned)));
    fields.extend(optional("PreviousParentGroup").map(|value| ("PreviousParentGroup", value)));
    fields.push(("Tags", crate::group_tags::sequence(text("Tags")).join(",")));
    let kept = |tag: &str| matches!(tag, "Entry" | "Group");
    let custom = doc.child(node, "CustomData").filter(|custom| !doc.children(*custom).is_empty());
    let doc = vault.doc_mut();
    for child in doc.children(node).to_vec() {
        if !kept(doc.tag(child)) && Some(child) != custom {
            doc.discard(child);
        }
    }
    for (index, (tag, value)) in fields.into_iter().enumerate() {
        let child = doc.create(tag);
        doc.set_text(child, Some(&value));
        doc.insert(node, index, child);
        if tag == "Times" {
            for (tag, value) in &times {
                doc.add(child, tag, Some(value));
            }
        }
    }
}

fn project(vault: &mut Vault) {
    for group in vault.groups() {
        project_group(vault, group.0);
    }
}

/// A vault with a recycle bin and complete groups, as KeePassXC writes them.
fn native_case() -> Case {
    let mut case = Case::phone(|vault| {
        let root = vault.root_group().unwrap();
        let bin = vault.add_group(root, "Synthetic recycle bin").0;
        let (meta, uuid) = (meta(vault), uuid_text(vault, bin));
        put(vault, meta, "RecycleBinUUID", &uuid);
    });
    case.reset(|vault| {
        for group in vault.groups() {
            let node = group.0;
            for (tag, value) in [
                ("Notes", ""),
                ("IconID", "48"),
                ("IsExpanded", "True"),
                ("DefaultAutoTypeSequence", ""),
                ("EnableAutoType", "null"),
                ("LastTopVisibleEntry", &null_uuid()),
                ("Tags", "synthetic,group"),
            ] {
                put(vault, node, tag, value);
            }
            if vault.doc().child(node, "EnableSearching").is_none() {
                put(vault, node, "EnableSearching", "null");
            }
            for clock in
                ["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged"]
            {
                set_time(vault, node, clock, day(0));
            }
        }
    });
    case
}

/// The case, after a change that both files have.
fn changed(change: impl FnOnce(&mut Vault)) -> Case {
    let mut case = native_case();
    case.reset(change);
    case
}

fn synthetic(vault: &Vault) -> NodeId {
    group(vault, "Synthetic group").0
}

fn metadata(vault: &mut Vault) {
    let (node, time) = (synthetic(vault), vault.encode_time(day(0)));
    for key in ["Synthetic property", "_LAST_MODIFIED", "KnownBad"] {
        add_item(vault, node, key, "synthetic group metadata", Some(&time));
    }
}

fn extended(case: &Case, groups: &str, options: Value) -> Object {
    let mut request = json!({"group_protocol": 2, "group_verification": groups});
    extend(&mut request, options);
    case.admit(request)
}

/// The image is refused for exactly these reasons and changes nothing.
fn assert_refused(case: &Case, result: &Object, expected: &Value, name: &str) {
    assert_eq!(state(result), "failed", "{name}: {result:?}");
    assert_eq!(diagnostics(result), *expected, "{name}");
    assert_eq!(fs::read(&case.target).unwrap(), fs::read(bundle(result).join("target.kdbx")).unwrap());
    assert_private(result);
}

#[test]
fn an_unchanged_group_can_be_written_again_by_another_client() {
    let case = native_case();
    let ledger = capsules(&case.open.vault());
    case.change_source(project);
    let (before, uploaded) = case.bytes();
    let checked = case.admit(json!({"check": true}));
    assert_eq!(state(&checked), "checked", "{checked:?}");
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    assert_eq!(result["group_verification"], policy::GROUP_VERIFICATION);
    assert_eq!(case.bytes(), (uploaded.clone(), uploaded));
    assert!(capsules(&case.open.vault()) == ledger);
    assert_eq!(fs::read(bundle(&result).join("target.kdbx")).unwrap(), before);
}

#[test]
fn defaults_and_other_spellings_mean_the_same() {
    for variation in ["omitted-defaults", "zero-optionals", "tristate-case", "empty-custom-data", "iso-times"]
    {
        let case = changed(|vault| {
            for group in vault.groups() {
                let node = group.0;
                match variation {
                    "omitted-defaults" => {
                        for tag in [
                            "Notes",
                            "DefaultAutoTypeSequence",
                            "IconID",
                            "EnableAutoType",
                            "EnableSearching",
                        ] {
                            let child = vault.doc().child(node, tag).unwrap();
                            if matches!(vault.doc().text(child), None | Some("" | "null" | "48")) {
                                vault.doc_mut().discard(child);
                            }
                        }
                    }
                    "zero-optionals" => {
                        for tag in ["CustomIconUUID", "PreviousParentGroup"] {
                            put(vault, node, tag, &null_uuid());
                        }
                    }
                    "tristate-case" => {
                        for tag in ["EnableAutoType", "EnableSearching"] {
                            let text = vault.doc().find_text(node, tag).unwrap().to_uppercase();
                            put(vault, node, tag, &text);
                        }
                    }
                    "empty-custom-data" => {
                        if vault.doc().child(node, "CustomData").is_none() {
                            vault.doc_mut().add(node, "CustomData", None);
                        }
                    }
                    _ => {
                        let times = times(vault, node);
                        for clock in ["CreationTime", "LastModificationTime", "LocationChanged"] {
                            put(vault, times, clock, "2024-01-01T00:00:00+00:00");
                        }
                    }
                }
            }
        });
        case.change_source(project);
        let result = case.admit(json!({"check": true}));
        assert!(ok(&result), "{variation}: {result:?}");
    }
}

#[test]
fn switches_custom_data_and_a_disabled_expiry_stay() {
    for value in ["null", "true", "false"] {
        let case = changed(|vault| {
            metadata(vault);
            let node = synthetic(vault);
            put(vault, node, "EnableAutoType", value);
            put(vault, node, "EnableSearching", value);
            set_time(vault, node, "ExpiryTime", day(14));
        });
        case.change_source(|vault| {
            project(vault);
            let doc = vault.doc();
            for clock in doc.find_all(synthetic(vault), "CustomData/Item/LastModificationTime") {
                vault.doc_mut().set_text(clock, Some("2024-01-01T03:00:00+03:00"));
            }
        });
        let result = case.admit(json!({}));
        assert_eq!(state(&result), "saved", "{result:?}");
        let vault = case.open.vault();
        let node = synthetic(&vault);
        for tag in ["EnableAutoType", "EnableSearching"] {
            assert_eq!(vault.doc().find_text(node, tag).unwrap().to_lowercase(), value);
        }
        assert_eq!(vault.doc().find_text(node, "Times/Expires"), Some("False"));
        assert_eq!(Group(node).time(&vault, "ExpiryTime"), Some(day(14)));
        assert_eq!(vault.doc().find_all(node, "CustomData/Item").len(), 3);
    }
}

fn change_group(vault: &mut Vault, change: &str) {
    const HALF: &str = "2024-01-01T00:00:00.500000+00:00";
    let node = synthetic(vault);
    let clocks = times(vault, node);
    let root = vault.root_group().unwrap().0;
    let item = find_item(vault, node, "Synthetic property");
    match change {
        "rename" => drop(put(vault, node, "Name", "synthetic different group")),
        "root-rename" => drop(put(vault, root, "Name", "synthetic different root")),
        "notes" => drop(put(vault, node, "Notes", "synthetic changed group notes")),
        "move" => {
            let bin = group(vault, "Synthetic recycle bin").0;
            vault.doc_mut().append(bin, node);
        }
        "created" => set_time(vault, node, "CreationTime", day(1)),
        "modified" => set_time(vault, node, "LastModificationTime", day(1)),
        "location" => set_time(vault, node, "LocationChanged", day(1)),
        "expiry-disabled" | "expiry-enabled" => set_time(vault, node, "ExpiryTime", day(1)),
        "expires" => drop(put(vault, clocks, "Expires", "True")),
        "tags" => drop(put(vault, node, "Tags", "synthetic different tags")),
        "autotype" => drop(put(vault, node, "DefaultAutoTypeSequence", "{PASSWORD}")),
        "enable-autotype" => drop(put(vault, node, "EnableAutoType", "True")),
        "enable-search" => drop(put(vault, node, "EnableSearching", "True")),
        "custom-value" => drop(put(vault, item, "Value", "synthetic changed metadata")),
        "custom-key" => drop(put(vault, item, "Key", "synthetic changed key")),
        "custom-drop" => vault.doc_mut().discard(item),
        "custom-clock" => {
            let time = vault.encode_time(day(1));
            put(vault, item, "LastModificationTime", &time);
        }
        "dictionary-clock-value" | "knownbad-value" => {
            let key = if change == "knownbad-value" { "KnownBad" } else { "_LAST_MODIFIED" };
            let item = find_item(vault, node, key);
            put(vault, item, "Value", "synthetic changed metadata");
        }
        "icon" => drop(put(vault, node, "IconID", "49")),
        "previous-parent" => {
            let uuid = uuid_text(vault, root);
            put(vault, node, "PreviousParentGroup", &uuid);
        }
        "unknown" => drop(put(vault, node, "SyntheticUnknown", "synthetic unknown metadata")),
        "created-fraction" => drop(put(vault, clocks, "CreationTime", HALF)),
        "modified-fraction" => drop(put(vault, clocks, "LastModificationTime", HALF)),
        "location-fraction" => drop(put(vault, clocks, "LocationChanged", HALF)),
        "expiry-fraction" => drop(put(vault, clocks, "ExpiryTime", HALF)),
        "custom-clock-fraction" => drop(put(vault, item, "LastModificationTime", HALF)),
        _ => panic!("unknown change {change}"),
    }
}

#[test]
fn a_changed_property_is_refused() {
    for change in [
        "rename",
        "root-rename",
        "notes",
        "move",
        "created",
        "modified",
        "location",
        "expiry-disabled",
        "expiry-enabled",
        "expires",
        "tags",
        "autotype",
        "enable-autotype",
        "enable-search",
        "custom-value",
        "custom-clock",
        "custom-key",
        "custom-drop",
        "dictionary-clock-value",
        "knownbad-value",
        "icon",
        "previous-parent",
        "unknown",
        "created-fraction",
        "modified-fraction",
        "location-fraction",
        "expiry-fraction",
        "custom-clock-fraction",
    ] {
        let case = changed(|vault| {
            metadata(vault);
            if change == "expiry-enabled" {
                let clocks = times(vault, synthetic(vault));
                put(vault, clocks, "Expires", "True");
            }
        });
        case.change_source(|vault| {
            project(vault);
            change_group(vault, change);
        });
        assert_refused(&case, &case.admit(json!({})), &json!({"group_metadata": 1}), change);
    }
}

#[test]
fn equal_moments_of_another_time_zone_mean_the_same() {
    let write = |vault: &mut Vault, text: &str| {
        let node = synthetic(vault);
        let clocks = times(vault, node);
        for clock in ["CreationTime", "LastModificationTime", "ExpiryTime", "LocationChanged"] {
            put(vault, clocks, clock, text);
        }
        let item = find_item(vault, node, "Synthetic property");
        put(vault, item, "LastModificationTime", text);
    };
    let case = changed(|vault| {
        metadata(vault);
        write(vault, "2024-01-01T00:00:00.500000+00:00");
    });
    case.change_source(|vault| write(vault, "2024-01-01T03:00:00.500000+03:00"));
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
}

#[test]
fn a_malformed_group_is_refused() {
    for change in [
        "repeated-tags",
        "repeated-time",
        "repeated-key",
        "invalid-switch",
        "switch-attribute",
        "time-attribute",
        "time-precision",
    ] {
        let case = native_case();
        case.change_source(|vault| {
            project(vault);
            let node = synthetic(vault);
            let find = |vault: &Vault, path: &str| vault.doc().find(node, path).unwrap();
            match change {
                "repeated-tags" => {
                    let child = find(vault, "Tags");
                    repeat(vault, child);
                }
                "repeated-time" => {
                    let child = find(vault, "Times/Expires");
                    repeat(vault, child);
                }
                "repeated-key" => {
                    metadata(vault);
                    let child = find(vault, "CustomData/Item");
                    repeat(vault, child);
                }
                "invalid-switch" => drop(put(vault, node, "EnableSearching", "synthetic invalid bool")),
                "switch-attribute" | "time-attribute" => {
                    let path =
                        if change == "time-attribute" { "Times/CreationTime" } else { "EnableSearching" };
                    let child = find(vault, path);
                    vault.doc_mut().set_attribute(child, "SyntheticAttribute", "value");
                }
                _ => {
                    let child = find(vault, "Times/CreationTime");
                    vault.doc_mut().set_text(child, Some("2024-01-01T00:00:00.1234567+00:00"));
                }
            }
        });
        assert_refused(&case, &case.admit(json!({})), &json!({"unsupported_structure": 1}), change);
    }
}

fn add_icons(vault: &mut Vault) -> [String; 2] {
    let ids = [random_uuid(), random_uuid()];
    let meta = meta(vault);
    let doc = vault.doc_mut();
    let icons = doc.child(meta, "CustomIcons").unwrap_or_else(|| doc.add(meta, "CustomIcons", None));
    for id in &ids {
        let icon = doc.add(icons, "Icon", None);
        doc.add(icon, "UUID", Some(id));
        doc.add(icon, "Data", Some(&encode64(b"synthetic icon")));
    }
    ids
}

#[test]
fn a_custom_icon_and_a_previous_parent_stay() {
    let mut icon = String::new();
    let mut parent = String::new();
    let case = changed(|vault| {
        icon = add_icons(vault)[0].clone();
        parent = uuid_text(vault, vault.root_group().unwrap().0);
        let node = synthetic(vault);
        put(vault, node, "CustomIconUUID", &icon);
        put(vault, node, "IconID", "0");
        put(vault, node, "PreviousParentGroup", &parent);
    });
    case.change_source(project);
    assert_eq!(state(&case.admit(json!({}))), "saved");
    let vault = case.open.vault();
    let node = synthetic(&vault);
    assert_eq!(vault.doc().find_text(node, "CustomIconUUID"), Some(&*icon));
    assert_eq!(vault.doc().find_text(node, "PreviousParentGroup"), Some(&*parent));
    case.change_source(|vault| {
        let node = synthetic(vault);
        put(vault, node, "CustomIconUUID", &null_uuid());
    });
    assert_refused(&case, &case.admit(json!({})), &json!({"group_metadata": 1}), "icon");
}

const TAGS: &str = policy::TAG_GROUP_VERIFICATION;
const NATIVE: &str = policy::NATIVE_GROUP_VERIFICATION;

#[test]
fn rewritten_tags_need_a_verifier_that_reads_them() {
    for raw in [
        "synthetic;group",
        " first ; second ",
        "a,a;A",
        ",;\t",
        r#""a;b",c\;d"#,
        "\u{e9}; e\u{301},\u{1f600}",
        " a&b ; <tag>,a&b ",
    ] {
        for groups in [TAGS, NATIVE] {
            let case = changed(|vault| {
                for group in vault.groups() {
                    put(vault, group.0, "Tags", raw);
                }
            });
            case.change_source(project);
            let strict = case.admit(json!({}));
            let count = case.open.vault().groups().len();
            assert_refused(&case, &strict, &json!({"group_metadata": count}), raw);
            let ledger = capsules(&case.open.vault());
            let (before, uploaded) = case.bytes();
            assert!(ok(&extended(&case, groups, json!({"check": true}))));
            let result = extended(&case, groups, json!({}));
            assert_eq!(state(&result), "saved", "{raw}: {result:?}");
            assert_eq!(
                (&result["group_protocol"], &result["group_verification"]),
                (&json!(2), &json!(groups))
            );
            assert_eq!(result["group_tag_verification"], crate::group_tags::VERIFICATION);
            let selection = if groups == NATIVE { group_selection::VERIFICATION } else { "strict-v1" };
            assert_eq!(result["group_selection"], selection);
            assert_eq!(case.bytes(), (uploaded.clone(), uploaded));
            assert!(capsules(&case.open.vault()) == ledger);
            assert_eq!(fs::read(bundle(&result).join("target.kdbx")).unwrap(), before);
            assert_eq!(state(&extended(&case, groups, json!({}))), "unchanged");
        }
    }
}

#[test]
fn other_tags_are_refused() {
    for (before, after) in [
        ("a,b", "b,a"),
        ("a,a", "a"),
        ("a", "A"),
        ("\u{e9}", "e\u{301}"),
        (r"a\;b", "a;b"),
        (r#""a;b""#, "a;b"),
        ("a b", "ab"),
        ("\u{a0}a\u{a0}", "a"),
        ("a\nb", "a b"),
        ("a&b,<tag>,a&b", "a&b,<tag>"),
    ] {
        for (groups, category) in [(TAGS, "group_metadata"), (NATIVE, "group_tags")] {
            let tag = |text: &'static str| {
                move |vault: &mut Vault| {
                    let root = vault.root_group().unwrap().0;
                    put(vault, root, "Tags", text);
                }
            };
            let case = changed(tag(before));
            case.change_source(tag(after));
            assert_refused(&case, &extended(&case, groups, json!({})), &json!({category: 1}), before);
        }
    }
}

/// The group result of the merge engine, for vaults in the order of their priority.
fn merged(vaults: &[&Vault]) -> Vault {
    let mut result = vaults[0].clone();
    for vault in &vaults[1..] {
        crate::native_merge::merge(&mut result, vault).unwrap();
    }
    super::super::synchronize_deletions(&mut result, vaults).unwrap();
    result
}

#[test]
fn the_newest_group_properties_are_selected() {
    for change in [
        "newer",
        "older",
        "tie",
        "expiry",
        "expires",
        "creation",
        "autotype",
        "search",
        "custom",
        "icon",
        "icon-zero",
        "unknown",
        "root-clock",
    ] {
        let case = changed(|vault| {
            let node = synthetic(vault);
            put(vault, node, "IconID", "12");
        });
        let left = case.saved();
        case.change_source(|vault| {
            let node = synthetic(vault);
            let clocks = times(vault, node);
            let days = match change {
                "older" => -1,
                "tie" => 0,
                _ => 3,
            };
            set_time(vault, node, "LastModificationTime", day(days));
            put(vault, node, "Name", "Synthetic selected name");
            put(vault, node, "Notes", "Synthetic selected notes");
            match change {
                "expiry" => set_time(vault, node, "ExpiryTime", day(20)),
                "expires" => drop(put(vault, clocks, "Expires", "True")),
                "creation" => set_time(vault, node, "CreationTime", day(1)),
                "autotype" => drop(put(vault, node, "DefaultAutoTypeSequence", "{USERNAME}")),
                "search" => drop(put(vault, node, "EnableSearching", "false")),
                "custom" => add_item(vault, node, "Synthetic metadata", "Synthetic value", None),
                "icon" => drop(put(vault, node, "IconID", "17")),
                "icon-zero" => drop(put(vault, node, "IconID", "0")),
                "unknown" => drop(put(vault, node, "SyntheticUnknown", "synthetic")),
                "root-clock" => {
                    let root = vault.root_group().unwrap().0;
                    set_time(vault, root, "LastModificationTime", day(3));
                }
                _ => {}
            }
        });
        let right = read(&case.source);
        if change != "unknown" {
            let native = merged(&[&left, &right]);
            group_selection::verify(&native, &[&left, &right]).unwrap();
            let chosen = native.find_group(Group(synthetic(&left)).uuid(&left).unwrap()).unwrap();
            let old = matches!(change, "older" | "tie");
            assert_eq!(
                chosen.name(&native),
                Some(if old { "Synthetic group" } else { "Synthetic selected name" })
            );
            let icon = if change == "icon" { "17" } else { "12" };
            assert_eq!(chosen.child_text(&native, "IconID"), Some(icon));
        }
        let result = extended(&case, NATIVE, json!({}));
        let acceptable = matches!(change, "newer" | "expiry" | "icon");
        assert_eq!(state(&result), if acceptable { "saved" } else { "failed" }, "{change}: {result:?}");
        if change == "unknown" {
            assert_eq!(diagnostics(&result), json!({"unsupported_group_metadata": 1}));
        }
    }
}

#[test]
fn a_move_and_a_change_of_one_group_are_both_needed() {
    let mut case = changed(|vault| {
        let root = vault.root_group().unwrap();
        let place = vault.add_group(root, "Synthetic destination").0;
        for clock in ["CreationTime", "LastModificationTime", "ExpiryTime", "LocationChanged"] {
            set_time(vault, place, clock, day(0));
        }
    });
    let current = case.saved();
    let mut held = current.clone();
    let place = group(&held, "Synthetic destination");
    let (node, root) = (synthetic(&held), uuid_text(&held, held.root_group().unwrap().0));
    move_to(&mut held, node, place, 2);
    put(&mut held, node, "PreviousParentGroup", &root);
    let mut incoming = current.clone();
    let node = synthetic(&incoming);
    put(&mut incoming, node, "Name", "Synthetic property winner");
    set_time(&mut incoming, node, "LastModificationTime", day(3));
    let mut selected = merged(&[&current, &held, &incoming]);
    group_selection::verify(&selected, &[&current, &held, &incoming]).unwrap();
    let chosen = group(&selected, "Synthetic property winner");
    assert_eq!(chosen.parent(&selected), find_group(&selected, "Synthetic destination"));
    assert_eq!(chosen.child_text(&selected, "PreviousParentGroup"), Some(&*root));
    assert!(group_selection::verify(&incoming, &[&current, &held]).is_err());
    save(&case.target, &mut held);
    case.reopen();
    save(&case.target, &mut current.clone());
    save(&case.source, &mut selected);
    let result = case.admit_native();
    assert!(state(&result) == "saved" && result["target_refreshed"] == true, "{result:?}");
}

#[test]
fn a_part_of_a_second_is_never_lost() {
    for clock in ["CreationTime", "LastModificationTime", "LocationChanged", "ExpiryTime"] {
        let case = changed(|vault| {
            let clocks = times(vault, synthetic(vault));
            put(vault, clocks, clock, FRACTION);
        });
        assert!(ok(&extended(&case, TAGS, json!({"check": true}))));
        let result = extended(&case, NATIVE, json!({}));
        assert_refused(&case, &result, &json!({"unsupported_group_metadata": 1}), clock);
    }
}

#[test]
fn ordinary_edits_of_a_phone_are_admitted() {
    let case = changed(|vault| {
        for group in vault.groups() {
            put(vault, group.0, "Tags", " Phone ; group,Phone ");
        }
    });
    let ledger = capsules(&case.open.vault());
    for (days, action) in [(2, "add"), (3, "edit"), (4, "delete")] {
        fs::copy(&case.target, &case.source).unwrap();
        case.change_source(|vault| {
            match action {
                "add" => {
                    let root = vault.root_group().unwrap();
                    add(vault, root, "Synthetic phone added");
                }
                "edit" => revise(vault, "Shared", "synthetic ordinary field edit", days),
                _ => {
                    let node = entry(vault, "Shared").0;
                    tombstone(vault, node, days);
                }
            }
            project(vault);
        });
        let result = case.admit_native();
        assert_eq!(state(&result), "saved", "{action}: {result:?}");
        assert!(capsules(&case.open.vault()) == ledger);
        let (target, source) = case.bytes();
        assert_eq!(target, source);
    }
    let vault = case.open.vault();
    assert!(find_entry(&vault, "Shared").is_none() && find_entry(&vault, "Synthetic phone added").is_some());
}

#[test]
fn a_moved_entry_and_a_touched_group_are_refused() {
    for (action, expected) in [
        ("move", json!({"location": 1})),
        ("recycle", json!({"location": 1})),
        ("touched-groups", json!({"group_times": 1})),
    ] {
        let case = native_case();
        case.change_source(|vault| {
            let shared = entry(vault, "Shared");
            let parent = shared.parent(vault).unwrap().0;
            if action == "touched-groups" {
                revise(vault, "Shared", "synthetic property edit", 4);
                let root = vault.root_group().unwrap().0;
                for node in [parent, root] {
                    set_time(vault, node, "LastModificationTime", day(4));
                }
            } else {
                let name = if action == "move" { "Delete empty group" } else { "Synthetic recycle bin" };
                let (place, previous) = (group(vault, name), uuid_text(vault, parent));
                move_to(vault, shared.0, place, 4);
                put(vault, shared.0, "PreviousParentGroup", &previous);
            }
            project(vault);
        });
        assert_refused(&case, &case.admit_native(), &expected, action);
    }
}

#[test]
fn groups_can_be_added_and_deleted_but_not_lost() {
    for kind in [
        "delete-empty",
        "delete-nonempty",
        "newer-than-delete",
        "new-group",
        "earliest-delete",
        "lost-group",
        "cycle",
        "root-delete",
        "archive-delete",
    ] {
        let mut case = changed(|vault| {
            let root = vault.root_group().unwrap();
            let branch = vault.add_group(root, "Synthetic branch");
            for clock in ["CreationTime", "LastModificationTime", "ExpiryTime", "LocationChanged"] {
                set_time(vault, branch.0, clock, day(0));
            }
            if kind == "delete-nonempty" {
                let child = add(vault, branch, "Synthetic retained child").0;
                set_time(vault, child, "LastModificationTime", day(8));
            }
            if kind == "cycle" {
                let child = vault.add_group(branch, "Synthetic descendant").0;
                set_time(vault, child, "LastModificationTime", day(0));
                set_time(vault, child, "LocationChanged", day(0));
            }
        });
        if kind == "earliest-delete" {
            case.change(&case.target, |vault| {
                let branch = group(vault, "Synthetic branch").0;
                record_deletion(vault, branch, day(-1));
            });
            case.reopen();
        }
        case.change_source(|vault| {
            let branch = group(vault, "Synthetic branch");
            let root = vault.root_group().unwrap();
            match kind {
                "delete-empty" => tombstone(vault, branch.0, 4),
                "delete-nonempty" | "newer-than-delete" | "earliest-delete" => {
                    if kind == "newer-than-delete" {
                        set_time(vault, branch.0, "LastModificationTime", day(6));
                    }
                    record_deletion(vault, branch.0, day(4));
                }
                "new-group" => {
                    let added = vault.add_group(root, "Synthetic incoming group").0;
                    set_time(vault, added, "LastModificationTime", day(4));
                }
                "lost-group" => branch.delete(vault),
                "cycle" => {
                    let child = group(vault, "Synthetic descendant");
                    vault.doc_mut().append(root.0, child.0);
                    move_to(vault, branch.0, child, 5);
                }
                "root-delete" => record_deletion(vault, root.0, day(8)),
                _ => {
                    let archive = archive(vault).0;
                    record_deletion(vault, archive, day(8));
                }
            }
        });
        let acceptable =
            matches!(kind, "delete-empty" | "delete-nonempty" | "newer-than-delete" | "new-group");
        let (left, right) = (case.saved(), read(&case.source));
        if acceptable {
            group_selection::verify(&merged(&[&left, &right]), &[&left, &right]).unwrap();
        }
        let before = fs::read(&case.target).unwrap();
        let result = case.admit_native();
        assert_eq!(ok(&result), acceptable, "{kind}: {result:?}");
        assert!(acceptable || fs::read(&case.target).unwrap() == before);
    }
}

#[test]
fn custom_data_of_a_group_is_never_dropped() {
    for change in ["value", "item-clock", "dictionary-clock", "drop", "fraction"] {
        let case = changed(|vault| {
            let node = synthetic(vault);
            add_item(vault, node, "Synthetic preserved metadata", "synthetic original", Some(FRACTION));
            add_item(vault, node, "_LAST_MODIFIED", "synthetic dictionary clock", None);
        });
        assert!(ok(&extended(&case, NATIVE, json!({"check": true}))));
        case.change_source(|vault| {
            let node = synthetic(vault);
            set_time(vault, node, "LastModificationTime", day(4));
            let item = find_item(vault, node, "Synthetic preserved metadata");
            match change {
                "value" => drop(put(vault, item, "Value", "synthetic different")),
                "item-clock" => drop(put(vault, item, "LastModificationTime", "2024-01-02T00:00:00+00:00")),
                "fraction" => {
                    put(vault, item, "LastModificationTime", "2024-01-01T00:00:00.123457+00:00");
                }
                "dictionary-clock" => {
                    let item = find_item(vault, node, "_LAST_MODIFIED");
                    put(vault, item, "Value", "synthetic changed clock");
                }
                _ => vault.doc_mut().discard(item),
            }
        });
        assert_refused(&case, &case.admit_native(), &json!({"group_custom_data": 1}), change);
    }
}

#[test]
fn the_selected_icon_of_a_group_is_needed() {
    for choice in ["new-custom", "builtin", "none"] {
        let mut ids = [String::new(), String::new()];
        let case = changed(|vault| {
            ids = add_icons(vault);
            let node = synthetic(vault);
            put(vault, node, "IconID", "0");
            put(vault, node, "CustomIconUUID", &ids[0]);
        });
        let left = case.saved();
        case.change_source(|vault| {
            let node = synthetic(vault);
            set_time(vault, node, "LastModificationTime", day(3));
            let icon = put(vault, node, "CustomIconUUID", &ids[1]);
            if choice != "new-custom" {
                vault.doc_mut().discard(icon);
                put(vault, node, "IconID", if choice == "builtin" { "17" } else { "0" });
            }
        });
        let right = read(&case.source);
        let native = merged(&[&left, &right]);
        group_selection::verify(&native, &[&left, &right]).unwrap();
        let expected = match choice {
            "new-custom" => Some(&*ids[1]),
            "builtin" => None,
            _ => Some(&*ids[0]),
        };
        let icon =
            native.doc().find_text(synthetic(&native), "CustomIconUUID").filter(|id| *id != null_uuid());
        assert_eq!(icon, expected, "{choice}");
        let result = case.admit_native();
        assert_eq!(ok(&result), choice != "none", "{choice}: {result:?}");
    }
}

#[test]
fn an_image_needs_the_groups_of_all_branches() {
    let mut case = native_case();
    let branch = |title: &'static str| {
        move |vault: &mut Vault| {
            let root = vault.root_group().unwrap();
            let place = vault.add_group(root, title);
            add(vault, place, title);
        }
    };
    let base = fs::read(&case.source).unwrap();
    case.change(&case.target, branch("Held branch"));
    case.reopen();
    let held = case.saved();
    write(&case.target, &base);
    case.change(&case.target, branch("External branch"));
    case.change_source(branch("Incoming branch"));
    let (current, incoming) = (case.saved(), read(&case.source));
    assert_refused(&case, &case.admit_native(), &json!({"group_membership": 2}), "branches");
    let mut native = merged(&[&current, &held, &incoming]);
    group_selection::verify(&native, &[&current, &held, &incoming]).unwrap();
    save(&case.source, &mut native);
    let result = case.admit_native();
    assert!(state(&result) == "saved" && result["target_refreshed"] == true, "{result:?}");
    for title in ["Held branch", "External branch", "Incoming branch"] {
        assert!(find_group(&case.open.vault(), title).is_some(), "{title}");
    }
}

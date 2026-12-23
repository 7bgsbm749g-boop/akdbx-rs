//! The admission of an image: its exact bytes become the vault, or nothing changes.

use super::*;
use std::os::unix::fs::symlink;

const NEWER: &str = "synthetic newer phone value";

fn edited(days: i64) -> Case {
    let case = Case::phone(|_| ());
    case.change_source(|vault| revise(vault, "Shared", NEWER, days));
    case
}

#[test]
fn an_admission_keeps_the_exact_bytes() {
    let case = edited(2);
    // The policy lets a client remove old history: the encrypted copies still have it.
    case.change_source(|vault| {
        let shared = entry(vault, "Shared");
        let history = vault.doc().child(shared.0, "History").unwrap();
        vault.doc_mut().discard(history);
    });
    let (before, incoming) = case.bytes();
    let ledger = capsules(&case.open.vault());
    assert_ne!(ledger.len(), 0);
    let checked = case.admit(json!({"check": true}));
    assert!(state(&checked) == "checked" && checked["exact_bytes"] == true, "{checked:?}");
    assert_eq!(fs::read(&case.target).unwrap(), before);
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    assert_eq!(
        (&result["policy"], &result["verification"]),
        (&json!(policy::POLICY), &json!(policy::VERIFICATION))
    );
    assert_eq!(case.bytes(), (incoming.clone(), incoming.clone()));
    let vault = case.open.vault();
    assert_eq!(entry(&vault, "Shared").password(&vault), Some(NEWER));
    assert!(capsules(&case.saved()) == ledger && case.open.revision() == 1);
    let bundle = bundle(&result);
    assert_eq!(bundle.parent(), Some(&*case.snapshots));
    for (name, data) in [
        ("target.kdbx", &before),
        ("broker.kdbx", &before),
        ("source.kdbx", &incoming),
        ("candidate.kdbx", &incoming),
    ] {
        assert_eq!(fs::read(bundle.join(name)).unwrap(), *data);
        assert_eq!(fs::metadata(bundle.join(name)).unwrap().permissions().mode() & 0o7777, 0o600);
    }
    assert_eq!(case.admit(json!({"operation_id": result["operation_id"]})), result);
    assert_eq!(state(&case.admit(json!({}))), "unchanged");
    // The same content with other seeds is another image.
    case.change_source(|_| ());
    assert_ne!(fs::read(&case.source).unwrap(), incoming);
    assert_eq!(state(&case.admit(json!({}))), "saved");
    let (target, source) = case.bytes();
    assert_eq!(target, source);
    assert_private(&result);
    // A new program finds the same receipt.
    let restarted = Open::new(&case.target, MASTER, None);
    assert_eq!(restarted.status(result["operation_id"].as_str().unwrap()), result);
    assert!(!restarted.store().recovery_required());
}

#[test]
fn a_refused_image_changes_nothing() {
    for groups in policy::GROUP_VERIFIERS {
        for change in [
            "missing",
            "older",
            "tie",
            "capsule-drop",
            "capsule-corrupt",
            "kdf",
            "cipher",
            "settings",
            "group",
            "protected",
            "tombstone",
        ] {
            let mut case = Case::phone(|_| ());
            if change == "tombstone" {
                case.change(&case.target, |vault| {
                    let node = entry(vault, "Delete me").0;
                    tombstone(vault, node, 1);
                });
                case.reopen();
            }
            let mut vault = read(&case.source);
            let shared = entry(&vault, "Shared");
            match change {
                "missing" => shared.delete(&mut vault),
                "older" | "tie" => {
                    shared.set_field(&mut vault, "Password", "synthetic refused", None);
                    let time = if change == "older" { day(-1) } else { day(0) };
                    set_time(&mut vault, shared.0, "LastModificationTime", time);
                }
                "capsule-drop" => archive(&vault).entries(&vault)[0].delete(&mut vault),
                "capsule-corrupt" => {
                    let capsule = archive(&vault).entries(&vault)[0];
                    let binary = vault.doc().child(capsule.0, "Binary").unwrap();
                    vault.doc_mut().discard(binary);
                    attach(&mut vault, capsule, "original-record.akdbx", b"not a capsule");
                }
                "kdf" => vault = rekeyed(&vault, MASTER, None, Cipher::Aes256, Kdf::Aes { rounds: 2 }),
                "cipher" => vault = rekeyed(&vault, MASTER, None, Cipher::ChaCha20, FAST),
                "settings" => {
                    let meta = meta(&vault);
                    put(&mut vault, meta, "DatabaseName", "synthetic changed settings");
                }
                "group" => {
                    let node = group(&vault, "Synthetic group").0;
                    put(&mut vault, node, "Name", "synthetic changed group");
                }
                "protected" => {
                    let node = value_node(&vault, shared, "Password");
                    vault.doc_mut().set_attribute(node, "Protected", "False");
                    set_time(&mut vault, shared.0, "LastModificationTime", day(1));
                }
                _ => {}
            }
            save(&case.source, &mut vault);
            let before = case.bytes();
            let result = case.admit(json!({"group_protocol": 2, "group_verification": groups.name()}));
            assert_eq!(state(&result), "failed", "{change}: {result:?}");
            assert_eq!(case.bytes(), before);
            assert_eq!(fs::read(bundle(&result).join("source.kdbx")).unwrap(), before.1);
            assert_private(&result);
        }
    }
}

#[test]
fn additions_and_recorded_deletions_are_admitted() {
    let case = edited(2);
    case.change_source(|vault| {
        let shared = entry(vault, "Shared");
        shared.set_field(vault, "Synthetic protected field", "synthetic field value", Some(true));
        attach(vault, shared, "synthetic.bin", b"synthetic bytes");
        let root = vault.root_group().unwrap();
        let group_ = vault.add_group(root, "New group");
        add(vault, group_, "New entry");
        for node in [entry(vault, "Delete me").0, group(vault, "Delete empty group").0] {
            tombstone(vault, node, 3);
        }
    });
    // The engine selects the same records.
    let mut merged = case.saved();
    let incoming = read(&case.source);
    assert!(crate::native_merge::merge(&mut merged, &incoming).unwrap());
    super::super::synchronize_deletions(&mut merged, &[&case.saved(), &incoming]).unwrap();
    crate::selection::verify(&incoming, &[&merged, &incoming], false).unwrap();
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    let saved = case.saved();
    let identities = |vault: &Vault| {
        let mut all: Vec<_> = versions::active_entries(vault).iter().map(|entry| entry.uuid(vault)).collect();
        all.sort();
        all
    };
    assert_eq!(identities(&saved), identities(&merged));
    assert_eq!(attachment(&saved, entry(&saved, "Shared")), b"synthetic bytes");
}

#[test]
fn entry_metadata_of_other_clients_is_admitted() {
    for style in [
        "empty-protected-password",
        "quality-false",
        "custom-data",
        "custom-data-timed",
        "tags-unicode",
        "autotype-associations",
        "expired",
        "creation-non-epoch",
        "iso-times",
        "iso-offset-times",
    ] {
        let case = Case::phone(|_| ());
        case.change_source(|vault| {
            let shared = selection::style(vault, style);
            set_time(vault, shared.0, "LastModificationTime", day(3));
        });
        let result = case.admit(json!({}));
        assert_eq!(state(&result), "saved", "{style}: {result:?}");
    }
}

#[test]
fn an_image_cannot_remove_another_branch() {
    let mut case = Case::phone(|_| ());
    let base = fs::read(&case.source).unwrap();
    // One entry is only in the open vault, one only on the disk, and one only in the image.
    let with = |path: &Path, title: &str| {
        write(path, &base);
        case.change(path, |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, title);
        });
    };
    with(&case.target, "Held only");
    case.open = Open::new(&case.target, MASTER, None);
    let held = fs::read(&case.target).unwrap();
    let with = |path: &Path, title: &str| {
        write(path, &base);
        case.change(path, |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, title);
        });
    };
    with(&case.target, "External only");
    with(&case.source, "Incoming only");
    let before = fs::read(&case.target).unwrap();
    let refused = case.admit(json!({}));
    assert_eq!(diagnostics(&refused)["missing_entry"], 2, "{refused:?}");
    assert_eq!(fs::read(&case.target).unwrap(), before);
    assert_eq!(fs::read(bundle(&refused).join("broker.kdbx")).unwrap(), held);
    let merged = case.merge(json!({"refresh_target": true, "preserve_conflicts": true}));
    assert_eq!(state(&merged), "saved", "{merged:?}");
    fs::copy(&case.target, &case.source).unwrap();
    case.change_source(|vault| revise(vault, "Shared", NEWER, 5));
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    for title in ["Held only", "External only", "Incoming only"] {
        assert!(find_entry(&case.open.vault(), title).is_some(), "{title}");
    }
}

#[test]
fn an_image_with_another_key_is_refused() {
    for incoming in [true, false] {
        let case = Case::phone(|_| ());
        let path = if incoming { &case.source } else { &case.target };
        save(path, &mut rekeyed(&read(path), "synthetic different master", None, Cipher::Aes256, FAST));
        let before = fs::read(&case.target).unwrap();
        let result = case.admit(json!({}));
        assert_eq!(state(&result), "failed");
        assert!(error(&result).contains("cannot be opened with"));
        assert_eq!(fs::read(&case.target).unwrap(), before);
    }
}

#[test]
fn a_race_or_fault_never_claims_success() {
    for groups in policy::GROUP_VERIFIERS {
        for phase in
            ["source-race", "target-race", "stage", "replace", "replaced", "receipt saved", "interrupt"]
        {
            let mut case = edited(2);
            let before = fs::read(&case.target).unwrap();
            let (target, source) = (case.target.clone(), case.source.clone());
            case.open.fail_at(move |point| {
                if point == "reread stage" {
                    match phase {
                        "source-race" => fs::write(&source, b"race").unwrap(),
                        "target-race" => fs::write(&target, b"race").unwrap(),
                        "interrupt" => interrupt(),
                        _ => {}
                    }
                }
                if point == phase { failure() } else { Ok(()) }
            });
            let operation = operation();
            let options = json!({
                "operation_id": operation,
                "group_protocol": 2,
                "group_verification": groups.name(),
            });
            let uncertain = matches!(phase, "replaced" | "receipt saved" | "interrupt");
            if phase == "interrupt" {
                interrupted(|| case.admit(options.clone()));
            } else {
                let result = case.admit(options.clone());
                assert_eq!(state(&result), if uncertain { "uncertain" } else { "failed" }, "{phase}");
                assert_private(&result);
            }
            assert_no_staged(&case);
            if phase == "target-race" {
                continue;
            }
            assert_eq!(
                fs::read(&case.target).unwrap() == before,
                !matches!(phase, "replaced" | "receipt saved")
            );
            case.reopen();
            let status = case.open.status(&operation);
            assert_eq!(state(&status), if uncertain { "uncertain" } else { "failed" });
            assert_eq!(
                (&status["group_verification"], &status["group_protocol"]),
                (&json!(groups.name()), &json!(2))
            );
            assert_eq!(case.open.store().recovery_required(), uncertain);
            assert!(!uncertain || !ok(&case.admit(json!({}))));
        }
    }
}

#[test]
fn a_wrong_option_starts_nothing() {
    let case = edited(2);
    for options in [
        json!({"policy": "capsule-v1"}),
        json!({"verification": "old"}),
        json!({"preserve_conflicts": true}),
        json!({"if_match": "*"}),
        json!({"group_verification": "unsupported-group-policy"}),
        json!({"group_verification": policy::TAG_GROUP_VERIFICATION}),
        json!({"group_verification": policy::NATIVE_GROUP_VERIFICATION}),
        json!({"snapshot_directory": null}),
    ] {
        let result = case.admit(options);
        assert!(!ok(&result) && result.len() == 2, "{result:?}");
    }
    assert_eq!(fs::read_dir(&case.snapshots).unwrap().count(), 0);
    let refused = case.admit(json!({"if_match": "f".repeat(64)}));
    assert_eq!(error(&refused), "encrypted target precondition failed; admission refused");
    let lock = case.open.broker.lock.lock();
    assert!(error(&case.admit(json!({}))).contains("busy"));
    drop(lock);
    let hash = versions::sha256_hex(&fs::read(&case.target).unwrap());
    assert_eq!(state(&case.admit(json!({"if_match": hash}))), "saved");
}

#[test]
fn a_changed_key_file_is_refused() {
    let mut case = Case::phone(|_| ());
    let key = case.folder.join("synthetic.key");
    write(&key, b"synthetic key material");
    let mut vault = rekeyed(&case.saved(), MASTER, Some(b"synthetic key material"), Cipher::Aes256, FAST);
    save(&case.target, &mut vault);
    save(&case.source, &mut vault);
    case.open = Open::new(&case.target, MASTER, Some(&key));
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    write(&key, b"changed synthetic key");
    assert!(error(&case.admit(json!({}))).contains("key file changed"));
}

#[test]
fn unsafe_paths_and_snapshot_folders_are_refused() {
    for change in [
        "symlink-source",
        "same-file",
        "public-snapshots",
        "inside-vault",
        "rebind",
        "missing-locator",
        "snapshot-race",
    ] {
        let case = edited(2);
        let before = fs::read(&case.target).unwrap();
        let folder = |path: PathBuf| {
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
            path
        };
        let mut snapshots = case.snapshots.clone();
        let retained = case.folder.join("retained");
        match change {
            "symlink-source" => {
                let real = case.folder.join("real.kdbx");
                fs::rename(&case.source, &real).unwrap();
                symlink(&real, &case.source).unwrap();
            }
            "same-file" => {
                fs::remove_file(&case.source).unwrap();
                fs::hard_link(&case.target, &case.source).unwrap();
            }
            "public-snapshots" => fs::set_permissions(&snapshots, Permissions::from_mode(0o755)).unwrap(),
            "inside-vault" => snapshots = folder(case.target.with_file_name("snapshots")),
            "rebind" | "missing-locator" => {
                assert!(ok(&case.admit(json!({"check": true}))));
                if change == "rebind" {
                    snapshots = folder(case.folder.join("other"));
                } else {
                    // Without the folder, an interrupted operation in it could not be seen.
                    fs::rename(&snapshots, &retained).unwrap();
                }
            }
            _ => {
                let path = snapshots.clone();
                case.open.fail_at(move |point| {
                    if point == "receipt prepared written" {
                        fs::rename(&path, &retained).unwrap();
                        fs::create_dir(&path).unwrap();
                        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
                    }
                    Ok(())
                });
            }
        }
        let result = case.admit(json!({"snapshot_directory": snapshots.to_str()}));
        assert!(!ok(&result), "{change}");
        assert_eq!(fs::read(&case.target).unwrap(), before, "{change}");
    }
}

#[test]
fn an_ambiguous_image_is_refused() {
    let unsupported = json!({"unsupported_structure": 1});
    for (change, expected) in [
        ("negative-binary", None),
        ("repeated-tombstone-uuid", None),
        ("database-knownbad", None),
        ("entry-uuid", Some(&unsupported)),
        ("group-uuid", Some(&unsupported)),
        ("setting", Some(&unsupported)),
        ("Meta", Some(&unsupported)),
        ("Root", Some(&unsupported)),
        ("copy", None),
    ] {
        let case = Case::phone(|vault| {
            let meta = meta(vault);
            put(vault, meta, "HistoryMaxItems", "10");
        });
        case.change_source(|vault| {
            let shared = entry(vault, "Shared");
            let root = vault.doc().root();
            match change {
                "negative-binary" => {
                    attach(vault, shared, "synthetic.bin", b"synthetic");
                    let node = vault.doc().find(shared.0, "Binary/Value").unwrap();
                    vault.doc_mut().set_attribute(node, "Ref", "-1");
                }
                "repeated-tombstone-uuid" => {
                    let node = entry(vault, "Delete me").0;
                    tombstone(vault, node, 3);
                    let node = vault.doc().find(root, "Root/DeletedObjects/DeletedObject/UUID").unwrap();
                    repeat(vault, node);
                }
                "database-knownbad" => {
                    let meta = meta(vault);
                    add_item(vault, meta, "KnownBad", "synthetic metadata", None);
                }
                "entry-uuid" => drop(vault.doc_mut().add(shared.0, "UUID", Some(&random_uuid()))),
                "group-uuid" => {
                    let node = vault.root_group().unwrap().0;
                    vault.doc_mut().add(node, "UUID", Some(&random_uuid()));
                }
                "setting" => {
                    let node = vault.meta("HistoryMaxItems").unwrap();
                    repeat(vault, node);
                }
                "Meta" | "Root" => {
                    let node = vault.doc().child(root, change).unwrap();
                    repeat(vault, node);
                }
                _ => {}
            }
        });
        if change == "copy" {
            // The disk gives back other bytes than it was given.
            let snapshots = case.snapshots.clone();
            case.open.fail_at(move |point| {
                if point == "reread broker.kdbx" {
                    write(&only_bundle(&snapshots).join("broker.kdbx"), b"synthetic corruption");
                }
                Ok(())
            });
        }
        let before = fs::read(&case.target).unwrap();
        let result = case.admit(json!({}));
        assert_eq!(state(&result), "failed", "{change}: {result:?}");
        if let Some(expected) = expected {
            assert_eq!(diagnostics(&result), *expected, "{change}");
        }
        if change == "copy" {
            assert_eq!(error(&result), "encrypted input snapshot verification failed; admission refused");
        }
        assert_eq!(fs::read(&case.target).unwrap(), before);
    }
}

#[test]
fn a_vault_without_preserved_versions_is_admitted() {
    let case = Case::new(4, |_| (), |vault| revise(vault, "Shared", NEWER, 2));
    let result = case.admit(json!({}));
    assert!(state(&result) == "saved" && result["retained_capsules"] == 0, "{result:?}");
}

#[test]
fn the_order_of_settings_does_not_matter() {
    let case = edited(2);
    case.change_source(|vault| {
        let nodes: Vec<NodeId> =
            vault.groups().into_iter().map(|group| group.0).chain([meta(vault)]).collect();
        for node in nodes {
            let doc = vault.doc_mut();
            for child in doc.children(node).to_vec() {
                doc.insert(node, 0, child);
            }
        }
    });
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
}

#[test]
fn a_newer_entry_survives_its_deletion_and_a_move() {
    let mut case = Case::phone(|_| ());
    case.change(&case.target, |vault| {
        let node = entry(vault, "Delete me").0;
        tombstone(vault, node, 2);
    });
    case.reopen();
    let record = {
        let vault = case.saved();
        let node = vault.doc().find(vault.doc().root(), "Root/DeletedObjects/DeletedObject").unwrap();
        vault.doc().extract(node)
    };
    case.change_source(|vault| {
        revise(vault, "Shared", NEWER, 4);
        let root = vault.root_group().unwrap();
        let place = vault.add_group(root, "New moved group");
        let shared = entry(vault, "Shared").0;
        move_to(vault, shared, place, 4000);
        let revived = entry(vault, "Delete me").0;
        set_time(vault, revived, "LastModificationTime", day(5));
        let doc = vault.doc_mut();
        let root = doc.child(doc.root(), "Root").unwrap();
        let container =
            doc.child(root, "DeletedObjects").unwrap_or_else(|| doc.add(root, "DeletedObjects", None));
        let copy = doc.copy_from(&record, record.root());
        doc.append(container, copy);
    });
    let result = case.admit(json!({}));
    assert_eq!(state(&result), "saved", "{result:?}");
    let vault = case.open.vault();
    assert_eq!(entry(&vault, "Shared").parent(&vault), find_group(&vault, "New moved group"));
    assert!(find_entry(&vault, "Delete me").is_some());
}

#[test]
fn changed_capsule_bytes_are_checked_again() {
    let mut vault = base(4);
    let ledger = versions::collect(&[&vault], true).unwrap();
    versions::ensure(&mut vault, &ledger).unwrap();
    let known = capsules(&vault);
    assert!(versions::archives(&vault, Some(&known)).unwrap() == known);
    let capsule = archive(&vault).entries(&vault)[0];
    let mut changed: Value = serde_json::from_slice(&attachment(&vault, capsule)).unwrap();
    changed["record"][2] = json!("synthetic changed capsule");
    let changed = json::compact(&changed).into_bytes();
    let binary = vault.doc().child(capsule.0, "Binary").unwrap();
    let name = capsule.attachments(&vault)[0].0.unwrap().to_owned();
    vault.doc_mut().discard(binary);
    attach(&mut vault, capsule, &name, &changed);
    let checksum = capsule
        .custom_names(&vault)
        .into_iter()
        .find(|name| capsule.field(&vault, name).is_some_and(|value| value.len() == 64))
        .unwrap()
        .to_owned();
    capsule.set_field(&mut vault, &checksum, &versions::sha256_hex(&changed), Some(true));
    assert!(versions::archives(&vault, Some(&known)).is_err());
}

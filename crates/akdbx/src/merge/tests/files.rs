//! The transaction: copies, receipts, races, faults and the adoption of a changed vault.

use super::*;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::mpsc;
use std::thread;

#[test]
fn a_merge_is_previewed_saved_and_repeated() {
    let case = Case::pair();
    let (original, incoming) = case.bytes();
    let checked = case.merge(json!({"check": true}));
    assert!(state(&checked) == "checked" && checked["changed"] == true, "{checked:?}");
    assert_eq!(case.bytes(), (original.clone(), incoming.clone()));
    assert!(find_entry(&case.open.vault(), "Right only").is_none());
    assert_eq!(case.open.revision(), 0);
    let result = case.merge(json!({}));
    assert!(ok(&result) && state(&result) == "saved", "{result:?}");
    let saved = case.saved();
    assert_eq!(saved.version(), (4, 1));
    for title in ["Left only", "Right only", "Shared"] {
        assert!(find_entry(&saved, title).is_some() && find_entry(&case.open.vault(), title).is_some());
    }
    assert_eq!(case.open.revision(), 1);
    let bundle = bundle(&result);
    assert_eq!(fs::read(bundle.join("target.kdbx")).unwrap(), original);
    assert_eq!(fs::read(bundle.join("source.kdbx")).unwrap(), incoming);
    assert_eq!(fs::read(bundle.join("candidate.kdbx")).unwrap(), fs::read(&case.target).unwrap());
    for item in fs::read_dir(&bundle).unwrap() {
        let path = item.unwrap().path();
        assert!(is_private(&path));
        let data = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
        assert!(!data.contains(MASTER) && !data.contains(SECRET));
    }
    assert!(is_private(&bundle));
    let before = case.bytes();
    let again = case.merge(json!({}));
    assert!(state(&again) == "unchanged" && again["changed"] == false, "{again:?}");
    assert_eq!(case.bytes(), before);
    // A known operation gives its receipt and saves nothing.
    let operation = result["operation_id"].clone();
    assert_eq!(case.merge(json!({"operation_id": operation})), result);
    let receipt: Value = serde_json::from_slice(&fs::read(bundle.join("receipt.json")).unwrap()).unwrap();
    assert_eq!(receipt["state"], "saved");
    assert_private(&result);
}

#[cfg(unix)]
#[test]
fn a_source_folder_can_be_read_only() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let case = Case::pair();
    let folder = case.folder.join("read-only");
    fs::create_dir(&folder).unwrap();
    let source = folder.join("source.kdbx");
    fs::copy(&case.source, &source).unwrap();
    let limit = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    limit(&source, 0o400);
    limit(&folder, 0o500);
    let result = case.merge(json!({"check": true, "source": source.to_str()}));
    let count = fs::read_dir(&folder).unwrap().count();
    limit(&folder, 0o700);
    assert!(state(&result) == "checked" && count == 1, "{result:?}");
}

#[test]
fn an_invalid_source_preserves_the_target() {
    for damage in [
        "different-key",
        "invalid-file",
        #[cfg(unix)]
        "symlink",
        "hardlink",
        "same-file",
        #[cfg(unix)]
        "symlink-parent",
        "unsafe-parent",
        "missing",
        #[cfg(unix)]
        "fifo",
        "relative",
        "parent-part",
    ] {
        let case = Case::pair();
        let mut source = case.source.clone();
        match damage {
            "different-key" => {
                let mut vault = Vault::create(Some("other"), None, Cipher::Aes256, FAST, 4).unwrap();
                save(&source, &mut vault);
            }
            "invalid-file" => write(&source, b"synthetic invalid encrypted input"),
            #[cfg(unix)]
            "symlink" => {
                fs::rename(&source, case.folder.join("real.kdbx")).unwrap();
                symlink(case.folder.join("real.kdbx"), &source).unwrap();
            }
            "hardlink" => fs::hard_link(&source, case.folder.join("link.kdbx")).unwrap(),
            "same-file" => source = case.target.clone(),
            #[cfg(unix)]
            "symlink-parent" => {
                symlink(&case.folder, case.folder.join("link")).unwrap();
                source = case.folder.join("link/source.kdbx");
            }
            "unsafe-parent" => {
                let folder = case.folder.join("unsafe");
                fs::create_dir(&folder).unwrap();
                share_with_writers(&folder);
                fs::copy(&source, folder.join("source.kdbx")).unwrap();
                source = folder.join("source.kdbx");
            }
            "missing" => fs::remove_file(&source).unwrap(),
            #[cfg(unix)]
            "fifo" => {
                fs::remove_file(&source).unwrap();
                fifo(&source);
            }
            "relative" => source = "source.kdbx".into(),
            // Windows resolves such a path by its text, before it opens a folder.
            #[cfg(unix)]
            _ => source = case.folder.join("vault/absent/../../source.kdbx"),
            #[cfg(windows)]
            _ => continue,
        }
        let before = fs::read(&case.target).unwrap();
        let result = case.merge(json!({"source": source.to_str()}));
        assert!(!ok(&result) && !error(&result).is_empty(), "{damage}");
        assert_eq!(fs::read(&case.target).unwrap(), before, "{damage}");
        assert!(!case.open.store().recovery_required(), "{damage}");
    }
}

#[cfg(unix)]
pub(super) fn fifo(path: &Path) {
    let mode = rustix::fs::Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(rustix::fs::CWD, path, rustix::fs::FileType::Fifo, mode, 0).unwrap();
}

#[test]
fn a_source_or_target_that_changes_during_the_merge_is_refused() {
    for changed in ["source", "target"] {
        let case = Case::pair();
        let (before, incoming) = case.bytes();
        let path = if changed == "source" { case.source.clone() } else { case.target.clone() };
        let race = [&*fs::read(&path).unwrap(), b"synthetic external change"].concat();
        let written = race.clone();
        case.open.fail_at(move |point| {
            if point == "merged" {
                fs::write(&path, &written).unwrap();
            }
            Ok(())
        });
        let result = case.merge(json!({}));
        assert!(error(&result).contains("changed on disk") && state(&result) == "failed", "{result:?}");
        let expected = if changed == "source" { (before, race) } else { (race, incoming.clone()) };
        assert_eq!(case.bytes(), expected);
        assert_eq!(fs::read(bundle(&result).join("source.kdbx")).unwrap(), incoming);
        assert!(find_entry(&case.open.vault(), "Right only").is_none());
    }
    let case = Case::pair();
    fs::write(&case.target, b"synthetic target change").unwrap();
    assert!(error(&case.merge(json!({}))).starts_with("target changed on disk; use explicit"));
}

#[test]
fn a_fault_never_claims_success_or_leaks() {
    for fault in
        ["engine", "reopen", "source.kdbx", "stage", "replace", "replaced", "durability", "receipt saved"]
    {
        let case = Case::pair();
        let (before, incoming) = case.bytes();
        let folder = case.target.parent().unwrap().to_owned();
        let broken = std::sync::atomic::AtomicBool::new(false);
        case.open.fail_at(move |point| {
            if fault == "reopen" && point == "merged" {
                write(&only_bundle(&folder).join("candidate.kdbx"), b"synthetic invalid candidate");
            }
            // The disk stops accepting data after the rename.
            if fault == "durability" && point == "replaced" {
                broken.store(true, Ordering::SeqCst);
            } else if point == "sync" && broken.load(Ordering::SeqCst) {
                return failure();
            }
            if point == fault { failure() } else { Ok(()) }
        });
        let result = case.merge(json!({}));
        assert!(!ok(&result), "{fault}");
        assert_private(&result);
        assert_no_staged(&case);
        assert_eq!(fs::read(&case.source).unwrap(), incoming);
        let copy = bundle(&result).join("target.kdbx");
        assert_eq!(fs::read(copy).unwrap(), before);
        if matches!(fault, "replaced" | "durability" | "receipt saved") {
            assert_eq!(state(&result), "uncertain", "{fault}");
            assert!(case.open.store().recovery_required());
            assert!(find_entry(&case.saved(), "Right only").is_some());
        } else {
            assert_eq!(state(&result), "failed", "{fault}");
            assert_eq!(fs::read(&case.target).unwrap(), before);
            assert!(find_entry(&case.open.vault(), "Right only").is_none());
            assert!(!case.open.store().recovery_required());
        }
        if fault == "durability" {
            assert_eq!(error(&result), "merge receipt could not be finalized; recovery required");
        } else if fault != "reopen" {
            assert_eq!(error(&result), "merge failed; save not confirmed", "{fault}");
        } else {
            assert_eq!(error(&result), "encrypted merge candidate could not be reopened");
        }
        assert_eq!(
            bundle(&result).join("candidate.kdbx").exists(),
            !matches!(fault, "engine" | "reopen" | "source.kdbx")
        );
    }
}

#[test]
fn only_one_operation_runs() {
    let case = Case::pair();
    let path = case.target.with_file_name(".target.kdbx.akdbx.lock");
    write(&path, b"");
    let lock = fs::File::options().write(true).open(&path).unwrap();
    lock.lock().unwrap();
    assert_eq!(error(&case.merge(json!({}))), "vault write busy; merge not started");
    drop(lock);
    let (entered, wait_entered) = mpsc::sync_channel(1);
    let (release, wait_release) = mpsc::sync_channel::<()>(1);
    let wait_release = Mutex::new(wait_release);
    case.open.fail_at(move |point| {
        if point == "engine" {
            entered.send(()).unwrap();
            wait_release.lock().recv().unwrap();
        }
        Ok(())
    });
    thread::scope(|scope| {
        let first = scope.spawn(|| case.merge(json!({})));
        wait_entered.recv().unwrap();
        assert_eq!(error(&case.merge(json!({}))), super::super::BUSY);
        assert_eq!(error(&case.open.status(&operation())), super::super::BUSY);
        release.send(()).unwrap();
        assert!(ok(&first.join().unwrap()));
    });
}

#[test]
fn both_vaults_use_the_key_file_that_opened_the_target() {
    let mut case = Case::pair();
    let key = case.folder.join("synthetic.key");
    let material: &[u8] = b"synthetic-keyfile-material-only-1234567890";
    write(&key, material);
    for path in [&case.target, &case.source] {
        let old = read(path);
        let mut vault = Vault::create(Some(MASTER), Some(material), Cipher::Aes256, FAST, 4).unwrap();
        *vault.doc_mut() = old.doc().clone();
        save(path, &mut vault);
    }
    case.open = Open::new(&case.target, MASTER, Some(&key));
    let result = case.merge(json!({}));
    assert!(ok(&result), "{result:?}");
    let saved = Vault::open(&fs::read(&case.target).unwrap(), Some(MASTER), Some(material)).unwrap();
    assert!(find_entry(&saved, "Right only").is_some());
    let before = fs::read(&case.target).unwrap();
    write(&key, b"synthetic-changed-keyfile");
    assert_eq!(error(&case.merge(json!({}))), "key file changed on disk; restart and unlock");
    assert_eq!(fs::read(&case.target).unwrap(), before);
}

#[test]
fn the_password_can_have_a_line_break() {
    let password = format!("{MASTER}\n");
    let old = base(4);
    let mut vault = Vault::create(Some(&password), None, Cipher::ChaCha20, FAST, 4).unwrap();
    *vault.doc_mut() = old.doc().clone();
    let case = Case::from(
        &mut vault.clone(),
        &mut vault,
        |_| (),
        |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, "Right only");
        },
    );
    assert_eq!(state(&case.merge(json!({}))), "saved");
    let saved = Vault::open(&fs::read(&case.target).unwrap(), Some(&password), None).unwrap();
    assert!(find_entry(&saved, "Right only").is_some());
    assert_eq!(saved.cipher().unwrap(), Cipher::ChaCha20);
}

#[test]
fn the_key_derivation_of_the_target_stays() {
    let kdf = Kdf::Argon2 { id: false, iterations: 2, memory: 1 << 20, parallelism: 2, version: 0x13 };
    let old = base(4);
    let mut vault = Vault::create(Some(MASTER), None, Cipher::Aes256, kdf, 4).unwrap();
    *vault.doc_mut() = old.doc().clone();
    let policy = vault.encryption_policy().unwrap();
    let case = Case::from(
        &mut vault.clone(),
        &mut vault,
        |_| (),
        |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, "Right only");
        },
    );
    assert_eq!(state(&case.merge(json!({}))), "saved");
    assert!(case.saved().encryption_policy().unwrap() == policy);
}

#[test]
fn a_request_with_a_wrong_option_starts_nothing() {
    let case = Case::pair();
    for (options, message) in [
        (json!({"operation_id": "A".repeat(32)}), "operation ID must be 32 lowercase hexadecimal characters"),
        (json!({"operation_id": null}), "operation ID must be 32 lowercase hexadecimal characters"),
        (json!({"check": 1}), "invalid merge check option"),
        (json!({"refresh_target": null}), "invalid merge check option"),
        (
            json!({"preserve_conflicts": true, "active_verification": "unknown"}),
            "unsupported active verification request; merge not started",
        ),
        (
            json!({"active_verification": "semantic-v1"}),
            "unsupported active verification request; merge not started",
        ),
        (json!({"source": "/synthetic\0"}), "merge source must be an absolute file path"),
        (json!({"source": null}), "merge source must be an absolute file path"),
    ] {
        let result = case.merge(options);
        assert_eq!((ok(&result), error(&result)), (false, message));
        assert_eq!(result.len(), 2);
    }
    let names = fs::read_dir(case.target.parent().unwrap()).unwrap().map(|name| name.unwrap().file_name());
    let made =
        names.filter(|name| *name != "target.kdbx" && !name.to_string_lossy().ends_with(".akdbx.lock"));
    assert_eq!(made.count(), 0);
    case.open.store().require_recovery();
    assert_eq!(error(&case.merge(json!({}))), "merge unavailable; require safe writable vault");
    assert_eq!(case.open.manager.capabilities()["merge_available"], false);
    assert_eq!(error(&Open::locked().status(&operation())), "merge database unavailable");
}

/// The broker, the disk and the source each have changes of their own.
fn three_branches() -> (Case, Vec<u8>) {
    let case = Case::new(
        4,
        |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, "Broker only");
            revise(vault, "Shared", "synthetic-broker-conflict", 1);
            let node = entry(vault, "Delete me").0;
            tombstone(vault, node, 4);
            let node = group(vault, "Delete empty group").0;
            tombstone(vault, node, 4);
        },
        |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, "Incoming only");
            revise(vault, "Shared", "synthetic-incoming-conflict", 3);
            let shared = entry(vault, "Shared");
            attach(vault, shared, "synthetic.txt", b"synthetic refresh attachment");
            revise(vault, "Edit after deletion", "synthetic-edit-newer-than-deletion", 5);
        },
    );
    let held = fs::read(&case.target).unwrap();
    // The other two branches come from the same base as the source.
    let mut external = read(&case.source);
    let incoming = entry(&external, "Incoming only");
    incoming.delete(&mut external);
    for title in ["Shared", "Edit after deletion"] {
        let current = entry(&external, title);
        let old = current.history(&external)[0];
        let parent = current.parent(&external).unwrap();
        move_to(&mut external, old.0, parent, 0);
        current.delete(&mut external);
    }
    let root = external.root_group().unwrap();
    add(&mut external, root, "External only");
    revise(&mut external, "Shared", "synthetic-external-conflict", 2);
    let node = entry(&external, "Edit after deletion").0;
    tombstone(&mut external, node, 4);
    let replacement = case.target.with_file_name("replacement.kdbx");
    save(&replacement, &mut external);
    fs::rename(replacement, &case.target).unwrap();
    (case, held)
}

fn assert_three_branches(vault: &Vault) {
    for title in ["Broker only", "External only", "Incoming only"] {
        assert!(find_entry(vault, title).is_some(), "{title}");
    }
    let shared = entry(vault, "Shared");
    assert_eq!(shared.password(vault), Some("synthetic-incoming-conflict"));
    let old = passwords(vault, shared);
    for password in ["synthetic-broker-conflict", "synthetic-external-conflict", SECRET] {
        assert!(old.contains(&password));
    }
    assert_eq!(attachment(vault, shared), b"synthetic refresh attachment");
    assert!(find_entry(vault, "Delete me").is_none() && find_group(vault, "Delete empty group").is_none());
    let revived = entry(vault, "Edit after deletion");
    assert_eq!(revived.password(vault), Some("synthetic-edit-newer-than-deletion"));
    assert!(passwords(vault, revived).contains(&SECRET));
}

#[test]
fn a_refresh_keeps_the_changes_of_all_three_branches() {
    let (case, held) = three_branches();
    let (external, incoming) = case.bytes();
    let refused = case.merge(json!({}));
    assert!(error(&refused).starts_with("target changed on disk"));
    let checked = case.merge(json!({"refresh_target": true, "check": true}));
    assert!(state(&checked) == "checked" && checked["target_refreshed"] == true, "{checked:?}");
    assert_eq!(*case.open.store().state().verified_encrypted.clone().unwrap(), held);
    assert_eq!(case.open.revision(), 0);
    let result = case.merge(json!({"refresh_target": true}));
    assert_eq!(state(&result), "saved", "{result:?}");
    assert_three_branches(&case.saved());
    assert_three_branches(&case.open.vault());
    assert_eq!(*case.open.store().state().verified_encrypted.clone().unwrap(), case.bytes().0);
    assert_eq!(case.open.revision(), 1);
    let bundle = bundle(&result);
    for (name, data) in [("broker.kdbx", &held), ("target.kdbx", &external), ("source.kdbx", &incoming)] {
        assert_eq!(fs::read(bundle.join(name)).unwrap(), *data);
    }
    assert!(find_entry(&read(&bundle.join("reconciled.kdbx")), "Broker only").is_some());
    let repeated = case.merge(json!({"refresh_target": true}));
    assert!(ok(&repeated) && repeated["after"] == result["after"] && repeated["target_refreshed"] == false);
}

#[test]
fn a_refresh_that_fails_keeps_the_open_vault_and_all_copies() {
    for fault in ["wrong-key", "invalid-file", "no-image", "wrong-image", "reconciled.kdbx", "race"] {
        let (case, held) = three_branches();
        match fault {
            "wrong-key" => {
                let mut vault = Vault::create(Some("other"), None, Cipher::Aes256, FAST, 4).unwrap();
                save(&case.target, &mut vault);
            }
            "invalid-file" => write(&case.target, b"synthetic invalid external target"),
            "no-image" => case.open.store().state().verified_encrypted = None,
            "wrong-image" => {
                case.open.store().state().verified_encrypted = Some(Arc::new(b"synthetic".to_vec()))
            }
            _ => {}
        }
        let race = case.target.clone();
        case.open.fail_at(move |point| {
            if fault == "race" && point == "merged" {
                fs::write(&race, b"synthetic concurrent change").unwrap();
            }
            if point == fault { failure() } else { Ok(()) }
        });
        let vault = case.open.vault();
        let external = fs::read(&case.target).unwrap();
        let result = case.merge(json!({"refresh_target": true}));
        assert_eq!(state(&result), "failed", "{fault}");
        let expected = match fault {
            "wrong-key" | "invalid-file" => {
                "current target or broker image cannot be opened with held credentials; refresh refused"
            }
            "no-image" | "wrong-image" => "verified broker image unavailable; refresh refused",
            "race" => "vault changed on disk; restart and unlock",
            _ => "merge failed; save not confirmed",
        };
        assert_eq!(error(&result), expected);
        assert!(Arc::ptr_eq(&vault, &case.open.vault()) && !case.open.store().recovery_required());
        if !fault.ends_with("-image") {
            assert_eq!(fs::read(bundle(&result).join("broker.kdbx")).unwrap(), held);
            assert_eq!(fs::read(bundle(&result).join("target.kdbx")).unwrap(), external);
        }
    }
}

#[test]
fn an_unchanged_file_from_outside_becomes_the_open_vault() {
    for fault in [None, Some("receipt unchanged")] {
        let case = Case::pair();
        case.change(&case.target, |vault| {
            let meta = meta(vault);
            put(vault, meta, "DatabaseName", "Synthetic external setting");
        });
        fs::copy(&case.target, &case.source).unwrap();
        let external = fs::read(&case.target).unwrap();
        if let Some(fault) = fault {
            case.open.fail_at(move |point| if point == fault { failure() } else { Ok(()) });
        }
        let result = case.merge(json!({"refresh_target": true}));
        assert_eq!(fs::read(&case.target).unwrap(), external);
        let vault = case.open.vault();
        let name = vault.doc().find_text(vault.doc().root(), "Meta/DatabaseName");
        assert_eq!(name, Some("Synthetic external setting"));
        assert_eq!(case.open.revision(), 1);
        assert_eq!(case.open.store().recovery_required(), fault.is_some());
        if fault.is_none() {
            assert!(state(&result) == "unchanged" && result["target_refreshed"] == true, "{result:?}");
            assert!(ok(&case.merge(json!({}))));
        } else {
            assert_eq!(state(&result), "uncertain");
        }
    }
}

#[test]
fn a_change_or_interruption_in_each_pass_of_a_refresh_keeps_the_disk() {
    // A refresh runs the engine for the open vault first, and then for the source.
    for (pass, interrupted_) in [(1, false), (2, false), (1, true), (2, true)] {
        let (case, _) = three_branches();
        let vault = case.open.vault();
        let path = case.target.clone();
        let passes = AtomicUsize::new(0);
        case.open.fail_at(move |point| {
            if point == "merged" && passes.fetch_add(1, Ordering::SeqCst) + 1 == pass {
                if interrupted_ {
                    interrupt();
                }
                fs::write(&path, b"synthetic newest external").unwrap();
            }
            Ok(())
        });
        let before = fs::read(&case.target).unwrap();
        let operation = operation();
        let options = json!({"refresh_target": true, "operation_id": operation});
        if interrupted_ {
            interrupted(|| case.merge(options));
            assert_eq!(fs::read(&case.target).unwrap(), before);
            assert_eq!(state(&case.open.status(&operation)), "uncertain");
        } else {
            let result = case.merge(options);
            assert_eq!(error(&result), "vault changed on disk; restart and unlock");
            assert_eq!(fs::read(&case.target).unwrap(), b"synthetic newest external");
        }
        assert_eq!(case.open.store().recovery_required(), interrupted_);
        assert!(Arc::ptr_eq(&vault, &case.open.vault()));
        assert_eq!(case.open.revision(), 0);
    }
}

#[test]
fn an_incomplete_earlier_receipt_blocks_a_refresh() {
    for earlier in ["prepared", "uncertain", "missing", "invalid"] {
        let (case, _) = three_branches();
        let operation = operation();
        let folder = case.target.with_file_name(format!(".target.kdbx.akdbx-merge-{operation}"));
        create_private_folder(&folder);
        match earlier {
            "missing" => {}
            "invalid" => write(&folder.join("receipt.json"), b"synthetic invalid receipt"),
            _ => {
                let receipt = json!({"ok": false, "operation_id": operation, "state": earlier});
                write(&folder.join("receipt.json"), json::compact(&receipt).as_bytes());
            }
        }
        let before = case.bytes();
        let result = case.merge(json!({"refresh_target": true}));
        assert!(!ok(&result) && error(&result).contains("recovery"), "{earlier}: {result:?}");
        assert_eq!(case.bytes(), before);
        assert!(case.open.store().recovery_required());
    }
}

#[test]
fn an_ambiguous_edit_of_the_open_vault_stops_before_the_engine() {
    let (case, _) = three_branches();
    // The disk has another value of the second in which the open vault changed.
    let current = entry(&case.saved(), "Shared").uuid(&case.saved()).unwrap();
    case.change(&case.target, |vault| {
        let shared = vault.find_entry(current).unwrap();
        shared.set_field(vault, "Password", "synthetic same second", None);
        set_time(vault, shared.0, "LastModificationTime", day(1));
    });
    case.open.fail_at(|point| if point == "engine" { interrupt() } else { Ok(()) });
    let result = case.merge(json!({"refresh_target": true}));
    assert!(state(&result) == "failed" && error(&result).contains("same-second"), "{result:?}");
}

#[cfg(unix)]
#[test]
fn a_pipe_in_place_of_the_vault_does_not_block_its_adoption() {
    let case = Case::pair();
    case.change(&case.target, |vault| {
        let meta = meta(vault);
        put(vault, meta, "DatabaseName", "Synthetic external setting");
    });
    fs::copy(&case.target, &case.source).unwrap();
    let path = case.target.clone();
    case.open.fail_at(move |point| {
        if point == "receipt prepared written" {
            fs::remove_file(&path).unwrap();
            fifo(&path);
        }
        Ok(())
    });
    let vault = case.open.vault();
    let result = case.merge(json!({"refresh_target": true}));
    assert!(!ok(&result), "{result:?}");
    assert!(Arc::ptr_eq(&vault, &case.open.vault()) && case.open.revision() == 0);
}

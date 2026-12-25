//! Receipts after an interruption: what a new program finds, and what it refuses.

#[cfg(unix)]
use super::files::fifo;
use super::*;
use crate::persistence::SaveError;
#[cfg(unix)]
use std::os::unix::fs::symlink;

const ACTIONS: [&str; 2] = ["merge", "admit"];

/// The source has one more entry than the vault.
fn addition() -> Case {
    Case::new(
        4,
        |_| (),
        |vault| {
            let root = vault.root_group().unwrap();
            add(vault, root, "Right only");
        },
    )
}

fn request(case: &Case, action: &str, options: Value) -> Value {
    if action == "admit" { case.admit_request(options) } else { case.merge_request(options) }
}

/// Save an unrelated change, as the program does between merges.
fn save_entry(open: &Open) -> std::result::Result<Vault, SaveError> {
    let change = |vault: &mut Vault| {
        let root = vault.root_group().unwrap();
        add(vault, root, "Synthetic later identity");
        Ok(())
    };
    open.store().commit(&open.vault(), change, |_| Ok(()))
}

fn stored(path: &Path) -> Object {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn bundle_name(operation: &str) -> String {
    format!(".target.kdbx.akdbx-merge-{operation}")
}

#[cfg(unix)]
#[test]
fn a_receipt_that_is_a_pipe_does_not_block() {
    use std::sync::mpsc;
    use std::time::Duration;
    for (external, locked) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut case = addition();
        let mut root = case.target.parent().unwrap().to_owned();
        if external {
            root = case.snapshots.clone();
            let store = case.open.store();
            let folder = store.directory(true).unwrap();
            use std::os::fd::AsFd;
            store.snapshot_directory(folder.as_fd(), root.to_str()).unwrap().unwrap();
        }
        if locked {
            case.open = Open::locked();
            case.open.manager.set_database(Some(case.target.clone()));
        }
        let operation = operation();
        let bundle = root.join(bundle_name(&operation));
        create_private_folder(&bundle);
        fifo(&bundle.join("receipt.json"));
        let (send, receive) = mpsc::channel();
        let open = Arc::new(case.open);
        let worker = Arc::clone(&open);
        std::thread::spawn(move || send.send(worker.status(&operation)));
        let answer = receive.recv_timeout(Duration::from_secs(10)).expect("the lookup does not wait");
        assert_eq!(Value::Object(answer), json!({"ok": false, "error": "unsafe merge receipt"}));
        assert!(open.broker.lock.try_lock().is_some());
    }
}

#[test]
fn a_receipt_that_cannot_be_finished_blocks_saves() {
    for (action, partial) in [("merge", false), ("merge", true), ("admit", false), ("admit", true)] {
        let mut case = addition();
        let before = case.bytes();
        let vault = case.open.vault();
        let folder =
            if action == "admit" { &case.snapshots } else { case.target.parent().unwrap() }.to_owned();
        case.open.fail_at(move |point| {
            if partial && point == "receipt prepared" {
                write(&only_bundle(&folder).join("receipt-next.json"), b"{");
                return failure();
            }
            if !partial && point == "source.kdbx" { failure() } else { Ok(()) }
        });
        let result = case.open.begin(request(&case, action, json!({})));
        assert!(!ok(&result) && case.bytes() == before);
        assert_eq!(state(&result), if partial { "uncertain" } else { "failed" });
        let receipt = bundle(&result).join("receipt.json");
        assert_eq!(state(&stored(&receipt)), if partial { "preparing" } else { "failed" });
        assert!(Arc::ptr_eq(&case.open.vault(), &vault));
        assert_eq!(case.open.store().recovery_required(), partial);
        assert_eq!(save_entry(&case.open).is_ok(), !partial);
        if partial {
            assert_eq!(case.bytes(), before);
            assert_eq!(fs::read(receipt.with_file_name("receipt-next.json")).unwrap(), b"{");
        }
        case.reopen();
        assert_eq!(case.open.store().recovery_required(), partial);
    }
}

#[test]
fn a_save_finds_the_interrupted_operation_of_another_program() {
    for action in ACTIONS {
        let case = addition();
        let peer = Open::new(&case.target, MASTER, None);
        peer.fail_at(|point| if point == "receipt prepared written" { interrupt() } else { Ok(()) });
        let before = case.bytes();
        let operation = operation();
        interrupted(|| peer.begin(request(&case, action, json!({"operation_id": operation}))));
        assert!(peer.store().recovery_required() && !case.open.store().recovery_required());
        let refused = save_entry(&case.open).err().unwrap();
        let message = if cfg!(windows) {
            "private writes unavailable; check vault/key changes and path safety"
        } else {
            "incomplete merge receipt; recovery required; update not saved"
        };
        assert_eq!(refused.public(), Some(message));
        assert!(case.open.store().recovery_required());
        assert_eq!(case.bytes(), before);
        for name in fs::read_dir(case.target.parent().unwrap()).unwrap() {
            assert!(!name.unwrap().file_name().to_string_lossy().contains(".akdbx-backup-"));
        }
        let status = case.open.status(&operation);
        assert_eq!((ok(&status), state(&status)), (false, "uncertain"));
        assert_eq!(
            error(&status),
            "merge interrupted or active; do not retry; inspect retained encrypted files"
        );
    }
}

#[test]
fn an_interruption_at_each_step_is_found_after_a_restart() {
    for action in ACTIONS {
        for (step, replaced) in [
            ("receipt preparing written", false),
            ("source.kdbx", false),
            ("receipt prepared written", false),
            ("replace", false),
            ("replaced", true),
            ("receipt saved", true),
        ] {
            let mut case = addition();
            let before = fs::read(&case.target).unwrap();
            case.open.fail_at(move |point| if point == step { interrupt() } else { Ok(()) });
            let operation = operation();
            interrupted(|| case.open.begin(request(&case, action, json!({"operation_id": operation}))));
            assert!(case.open.store().recovery_required(), "{action} {step}");
            assert_no_staged(&case);
            assert_eq!(fs::read(&case.target).unwrap() != before, replaced);
            case.reopen();
            assert!(case.open.store().recovery_required(), "{action} {step}");
            assert!(!case.open.store().merge_writable() || !ok(&case.merge(json!({}))));
            assert_eq!(state(&case.open.status(&operation)), "uncertain");
        }
    }
}

#[test]
fn a_restart_needs_a_trusted_receipt() {
    for external in [false, true] {
        for change in [
            "checked",
            "prepared",
            "receipt-mode",
            "bundle-0755",
            "bundle-0777",
            "hardlink",
            "wrong-id",
            "missing-id",
        ] {
            let mut case = addition();
            let action = if external { "admit" } else { "merge" };
            let checked = case.open.begin(request(&case, action, json!({"check": true})));
            assert_eq!(state(&checked), "checked", "{checked:?}");
            let receipt = bundle(&checked).join("receipt.json");
            let mut value = stored(&receipt);
            match change {
                "prepared" => drop(value.insert("state".into(), json!("prepared"))),
                "wrong-id" => drop(value.insert("operation_id".into(), json!(operation()))),
                "missing-id" => drop(value.shift_remove("operation_id")),
                "receipt-mode" => share(&receipt),
                "bundle-0755" => share(receipt.parent().unwrap()),
                "bundle-0777" => share_with_writers(receipt.parent().unwrap()),
                "hardlink" => fs::hard_link(&receipt, receipt.with_file_name("link.json")).unwrap(),
                _ => {}
            }
            if matches!(change, "prepared" | "wrong-id" | "missing-id") {
                fs::write(&receipt, json::compact(&Value::Object(value))).unwrap();
            }
            let before = (fs::read(&case.target).unwrap(), fs::read(&receipt).unwrap());
            case.reopen();
            let blocked = change != "checked";
            assert_eq!(case.open.store().recovery_required(), blocked, "{change}");
            assert_eq!(case.open.manager.capabilities()["merge_available"], !blocked);
            let status = case.open.status(checked["operation_id"].as_str().unwrap());
            assert_eq!(ok(&status), !blocked, "{change} {status:?}");
            assert_eq!((fs::read(&case.target).unwrap(), fs::read(&receipt).unwrap()), before);
        }
    }
}

/// Another path of the vault. A link to the file has another name, so its receipts would have one too.
#[cfg(unix)]
fn alias(case: &Case, kind: &str) -> PathBuf {
    let link = case.folder.join("alias.kdbx");
    match kind {
        "file" => symlink(&case.target, &link).unwrap(),
        "folder" => {
            symlink(case.target.parent().unwrap(), &link).unwrap();
            return link.join("target.kdbx");
        }
        _ => return case.target.clone(),
    }
    link
}

/// A link needs a right that an ordinary Windows account does not have.
#[cfg(windows)]
fn alias(case: &Case, _kind: &str) -> PathBuf {
    case.target.clone()
}

#[test]
fn a_locked_program_finds_the_receipt_behind_a_link() {
    let kinds: &[&str] = if cfg!(unix) { &["file", "folder", "none"] } else { &["none"] };
    for kind in kinds {
        for action in ACTIONS {
            for (saved, present) in [(true, true), (true, false), (false, true), (false, false)] {
                let mut case = addition();
                let path = alias(&case, kind);
                case.open = Open::new(&path, MASTER, None);
                let operation = operation();
                let request = request(&case, action, json!({"operation_id": operation}));
                if saved {
                    assert_eq!(state(&case.open.begin(request)), "saved");
                } else {
                    let step = "receipt prepared written";
                    case.open.fail_at(move |point| if point == step { interrupt() } else { Ok(()) });
                    interrupted(|| case.open.begin(request));
                }
                let root = if action == "admit" { &case.snapshots } else { case.target.parent().unwrap() };
                let receipt = root.join(bundle_name(&operation)).join("receipt.json");
                let before = fs::read(&receipt).unwrap();
                if !present {
                    fs::remove_file(&case.target).unwrap();
                }
                let locked = Open::locked();
                locked.manager.set_database(Some(path));
                let status = locked.status(&operation);
                assert_eq!(state(&status), if saved { "saved" } else { "uncertain" }, "{kind} {action}");
                assert_eq!(ok(&status), saved);
                assert_eq!(status["receipt_path"], receipt.to_str().unwrap());
                assert!(fs::read(&receipt).unwrap() == before && case.target.exists() == present);
            }
        }
    }
}

#[test]
fn a_link_to_the_vault_excuses_no_unsafe_receipt() {
    for change in [
        "folder",
        #[cfg(unix)]
        "receipt-link",
        "receipt-mode",
        "receipt-corrupt",
    ] {
        let mut case = addition();
        let path = alias(&case, "file");
        case.open = Open::new(&path, MASTER, None);
        let saved = case.merge(json!({}));
        assert!(ok(&saved));
        let receipt = bundle(&saved).join("receipt.json");
        match change {
            "folder" => share_with_writers(case.target.parent().unwrap()),
            #[cfg(unix)]
            "receipt-link" => {
                let original = receipt.with_file_name("original.json");
                fs::rename(&receipt, &original).unwrap();
                symlink(&original, &receipt).unwrap();
            }
            "receipt-mode" => share(&receipt),
            _ => fs::write(&receipt, b"not a receipt").unwrap(),
        }
        let locked = Open::locked();
        locked.manager.set_database(Some(path));
        assert!(!ok(&locked.status(saved["operation_id"].as_str().unwrap())), "{change}");
    }
}

#[test]
fn an_unknown_operation_has_no_receipt() {
    let case = addition();
    let status = case.open.status(&operation());
    assert_eq!(error(&status), "merge receipt not found; do not infer success");
    assert_eq!(
        error(&case.open.status("../../x")),
        "operation ID must be 32 lowercase hexadecimal characters"
    );
}

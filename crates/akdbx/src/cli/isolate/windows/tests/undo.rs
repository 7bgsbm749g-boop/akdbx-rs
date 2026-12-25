//! `--undo` of a vault in place, and records of earlier versions.

use super::*;

const SNAPSHOTS: &str = r"C:\Users\alice\Snapshots";

/// A snapshot folder that the vault's locator binds, with a bundle of the broker account.
fn bind_snapshots(lab: &Lab, folder: &str, policy: &str) -> String {
    let locator = json!({"snapshot_directory": folder, "policy": policy});
    lab.file(&sync(".vault.kdbx.akdbx-admission.json"), locator.to_string());
    let bundle = format!(r"{folder}\.vault.kdbx.akdbx-merge-1");
    lab.file(&format!(r"{bundle}\target.kdbx"), "kdbx");
    lab.own(&bundle, ACCOUNT_SID);
    lab.own(&format!(r"{bundle}\target.kdbx"), ACCOUNT_SID);
    lab.change_node(folder, |node| {
        node.entries.insert(ACCOUNT_SID.to_owned(), (rights::FULL, true));
    });
    bundle
}

#[test]
fn undo_gives_the_broker_back_to_the_user() {
    let lab = Lab::new();
    let task = lab.task();
    lab.first(&[]).ok();
    // The broker saved the vault and made a save record: both belong to its account.
    let receipt = sync(".vault.kdbx.akdbx-commit-1.json");
    lab.file(&receipt, "{}");
    lab.own(&receipt, ACCOUNT_SID);
    lab.own(VAULT, ACCOUNT_SID);
    let planned = lab.run(&["--undo", "--dry-run"]).ok();
    assert!(lab.script.borrow().calls.is_empty());
    let result = lab.undo().ok();
    assert_eq!(planned.answer["changes"], result.answer["changes"]);
    assert!(lab.script.borrow().services.is_empty() && lab.entries().is_empty());
    assert!(!lab.exists(&Lab::trust_path()) && !lab.exists(&Lab::record_path()));
    assert_eq!((lab.node(VAULT).sddl, lab.node(VAULT).owner), (INHERITED.into(), USER_SID.into()));
    assert_eq!(lab.node(&receipt).sddl, PRIVATE_FILE);
    assert_eq!(lab.task(), task);
    let order = ["stop_service", "delete_service", "set_security", "enable_task true", "run_task"];
    assert!(order.map(|call| lab.place(call)).is_sorted());
    let text = r"net user akdbx-alice /delete, then delete C:\Program Files\akdbx\akdbx-alice and the account's profile folder C:\Users\akdbx-alice.";
    assert!(result.has("next", text));
    lab.undo().refused("has no isolated broker");
}

#[test]
fn undo_names_the_profile_folder_that_windows_chose() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let place = WinPath::new(r"D:\Profiles\akdbx-alice.PC");
    lab.set(|script| script.profiles.insert(ACCOUNT_SID.to_owned(), place));
    assert!(lab.undo().ok().has("next", r"profile folder D:\Profiles\akdbx-alice.PC."));
}

#[test]
fn undo_puts_an_earlier_trust_file_back_byte_for_byte() {
    // Windows PowerShell writes UTF-16 with a byte order mark.
    let text = "\u{feff}{\"version\": 1}\r\n";
    let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for data in [wide, b"{\"version\": 1}".to_vec()] {
        let lab = Lab::new();
        lab.file(&Lab::trust_path(), &data);
        lab.first(&[]).ok();
        assert_eq!(lab.trust()["pipe"], r"\\.\pipe\akdbx-alice");
        lab.again(&[]).ok();
        lab.undo().ok();
        assert_eq!(lab.node(&Lab::trust_path()).data, Some(data));
    }
}

#[test]
fn undo_gives_the_vault_its_first_owner_and_access_list() {
    let before = format!("O:BAD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;{USER_SID})");
    let lab = Lab::new();
    // An entry from before the run goes with the others.
    lab.change_node(VAULT, |node| {
        node.set(&before);
        node.entries.insert(ACCOUNT_SID.to_owned(), (rights::MODIFY, false));
    });
    lab.first(&[]).ok();
    assert!(lab.record()["granted"].as_array().unwrap().contains(&json!([VAULT, "vault"])));
    lab.own(VAULT, ACCOUNT_SID);
    lab.undo().ok();
    assert_eq!((lab.node(VAULT).sddl, lab.node(VAULT).owner), (before, "S-1-5-32-544".into()));
}

#[test]
fn undo_leaves_a_link_alone() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let backups = sync(".vault.kdbx.akdbx-backups");
    lab.change_node(&backups, |node| {
        node.is_link = true;
        ACCOUNT_SID.clone_into(&mut node.owner);
    });
    let result = lab.undo().ok();
    assert!(result.has("notes", &format!("{backups} is left as it is")));
    assert_eq!(lab.node(&backups).owner, ACCOUNT_SID);
}

#[test]
fn undo_leaves_a_logon_task_that_now_belongs_to_another_user() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let task = Logon { enabled: true, running: false, user: r"PC\bob", description: SETUP_TASK };
    lab.set(|script| script.task = Some(task.clone()));
    assert!(lab.undo().ok().has("notes", "now belongs to another user"));
    assert_eq!(lab.task(), task);
}

#[test]
fn undo_starts_a_logon_task_that_was_made_after_the_first_run() {
    let lab = Lab::new();
    let task = lab.set(|script| script.task.take());
    lab.set(|script| script.pipes.clear());
    lab.first(&[]).ok();
    lab.set(|script| script.task.clone_from(&task));
    lab.again(&[]).ok();
    assert!(!lab.task().enabled);
    lab.undo().ok();
    assert_eq!(Some(lab.task()), task);
}

#[test]
fn a_service_without_its_mark_is_known_by_the_command_of_the_record() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    // The run stopped between the service and its description.
    let unmark = || lab.set(|script| script.services.get_mut(ACCOUNT).unwrap().description.clear());
    unmark();
    lab.again(&[]).ok();
    assert!(lab.script.borrow().services[ACCOUNT].description.contains(SERVICE_MARKER));
    unmark();
    lab.undo().ok();
    assert!(lab.script.borrow().services.is_empty());
    lab.first(&[]).ok();
    lab.set(|script| {
        let service = script.services.get_mut(ACCOUNT).unwrap();
        (service.command, service.description) = ("other".to_owned(), String::new());
    });
    lab.undo().refused("the service akdbx-alice was not made by akdbx isolate");
}

#[test]
fn undo_gives_back_the_snapshots_in_the_bound_folder() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let bundle = bind_snapshots(&lab, SNAPSHOTS, "snapshot-admission-v1");
    lab.undo().ok();
    assert_eq!(lab.node(&bundle).sddl, PRIVATE_FOLDER);
    assert_eq!(lab.node(&format!(r"{bundle}\target.kdbx")).sddl, PRIVATE_FILE);
    // The folder itself keeps its owner and access list; only the entry goes.
    assert!(lab.entry(SNAPSHOTS).is_none() && lab.node(SNAPSHOTS).sddl == INHERITED);
}

#[test]
fn undo_leaves_a_snapshot_folder_that_the_vault_store_refuses() {
    for (folder, policy) in [
        (SNAPSHOTS, "windows-admission-v1"),
        (r"C:\Users\alice\Sync\inner", "snapshot-admission-v1"),
        (r"C:\Users\alice\Sync\..\Snapshots", "snapshot-admission-v1"),
    ] {
        let lab = Lab::new();
        lab.first(&[]).ok();
        let real = WinPath::normal(folder);
        let bundle = bind_snapshots(&lab, real.as_str(), policy);
        let locator = json!({"snapshot_directory": folder, "policy": policy});
        lab.file(&sync(".vault.kdbx.akdbx-admission.json"), locator.to_string());
        let result = lab.undo().ok();
        assert_eq!(lab.node(&bundle).owner, ACCOUNT_SID);
        let is_unknown = policy != "snapshot-admission-v1";
        assert_eq!(result.has("notes", "not a snapshot locator that akdbx accepts"), is_unknown);
    }
}

#[test]
fn undo_keeps_its_record_when_it_cannot_find_every_file() {
    for fail in [r"names C:\Users\alice\Sync", &format!("read {}", sync(".vault.kdbx.akdbx-admission.json"))]
    {
        let lab = Lab::new();
        lab.first(&[]).ok();
        bind_snapshots(&lab, SNAPSHOTS, "snapshot-admission-v1");
        lab.set(|script| script.fail = Some(fail.to_owned()));
        lab.undo().failed();
        assert_eq!(lab.record()["given_back"], Value::Null);
        lab.set(|script| script.fail = None);
        lab.undo().ok();
        assert!(lab.entries().is_empty(), "{fail}");
    }
}

/// The state after a run of a version whose programs ran in an interpreter that the computer had.
fn earlier_version(is_old: bool) -> Lab {
    let lab = Lab::new();
    lab.first(&[]).ok();
    lab.remove(&format!(r"{INSTALL}\lib"));
    lab.file(&format!(r"{INSTALL}\lib\akdbx\__init__.py"), "");
    let command = format!(
        r#""C:\Program Files\Python313\python.exe" -I -S -c "import sys" "{INSTALL}\lib" --socket \\.\pipe\akdbx-alice serve {VAULT} --client-sid {USER_SID} --relay"#
    );
    let mut record = lab.record();
    record["python"] = r"C:\Program Files\Python313\python.exe".into();
    record["installed_with"] = json!([r"C:\Program Files\Python313\python.exe", "3.13.1"]);
    record["service_command"] = command.as_str().into();
    if is_old {
        for key in ["cdp_profile", "cdp_from_flag", "default_route", "applied_routes", "secret_sinks"] {
            record.as_object_mut().unwrap().remove(key).unwrap();
        }
    }
    lab.file(&Lab::record_path(), serde_json::to_string_pretty(&record).unwrap());
    lab.set(|script| script.services.get_mut(ACCOUNT).unwrap().command = command);
    lab
}

#[test]
fn undo_reverses_a_run_of_an_earlier_version() {
    for is_old in [false, true] {
        let lab = earlier_version(is_old);
        lab.own(VAULT, ACCOUNT_SID);
        lab.undo().ok();
        assert!(lab.script.borrow().services.is_empty() && lab.entries().is_empty() && lab.task().running);
        assert_eq!(lab.node(VAULT).sddl, INHERITED);
    }
}

#[test]
fn a_run_replaces_the_installation_of_an_earlier_version() {
    for is_old in [false, true] {
        let lab = earlier_version(is_old);
        let result = lab.first(&["--python", r"C:\old\python.exe"]).ok();
        for part in ["install akdbx", "change the Windows service", "restart the service"] {
            assert!(result.has("changes", part), "{part}");
        }
        assert_eq!(result.has("next", "Pins use the browser extension route"), is_old);
        assert_eq!(
            (lab.names_in(INSTALL), lab.names_in(&format!(r"{INSTALL}\lib")).len()),
            (vec!["lib".into()], 3)
        );
        assert!(lab.command().contains(r"\lib\akdbx.exe"));
        let record = lab.record();
        // The next run of the earlier version installs again.
        let python = r"C:\Program Files\Python313\python.exe";
        assert_eq!((&record["python"], &record["installed_with"]), (&json!(python), &Value::Null));
        assert_eq!(lab.again(&[]).ok().lines("changes"), [""; 0]);
    }
}

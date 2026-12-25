//! The first run, later runs, and the refusals before a change.

use super::*;
use crate::client_trust::windows::parse;
use crate::versions::sha256_hex;
use std::path::Path;

fn no_change(lab: &Lab) {
    assert!(lab.script.borrow().accounts.is_empty() && lab.script.borrow().services.is_empty());
    assert!(lab.task().enabled && lab.entries().is_empty());
    assert!(!lab.exists(r"C:\Program Files\akdbx"));
}

#[test]
fn a_run_creates_the_account_the_service_the_access_and_the_trust_file() {
    let lab = Lab::new();
    let result = lab.first(&["--relay-url", RELAY]).ok();
    assert_eq!((&result.answer["origin"], &result.answer["account"]), (&json!(ORIGIN), &json!(ACCOUNT)));
    // The user's broker stops first.
    let order = ["enable_task false", "stop_task", "create_account", "create_folders", "grant ", "run_as "];
    let places = order.map(|call| lab.place(call));
    assert!(places.is_sorted() && places[5] < lab.place("write_service"), "{places:?}");
    assert!(lab.place("write_service") < lab.place("start_service"));
    assert_eq!(
        lab.task(),
        Logon { enabled: false, running: false, user: r"PC\alice", description: SETUP_TASK }
    );
    lab.place(&format!("grant_service_logon {ACCOUNT_SID}"));
    lab.place("hide_account akdbx-alice");
    assert_eq!(lab.names_in(INSTALL), ["lib"]);
    let programs = ["akdbx-browser-import.exe", "akdbx-extension-host.exe", "akdbx.exe"];
    assert_eq!(lab.names_in(&format!(r"{INSTALL}\lib")), programs);
    assert_eq!(lab.entry(PROFILE), Some((rights::READ_EXECUTE, false)));
    assert_eq!(lab.entry(r"C:\Users\alice\Sync"), Some((rights::MODIFY, true)));
    assert_eq!(lab.entry(VAULT), Some((rights::MODIFY, false)));
    for name in [".vault.kdbx.akdbx.lock", ".vault.kdbx.akdbx-backups", r".vault.kdbx.akdbx-backups\one.kdbx"]
    {
        assert_eq!(lab.entry(&sync(name)), Some((rights::FULL, false)), "{name}");
    }
    // Only the entry of the folder reaches the other files.
    assert_eq!(lab.entries().len(), 6);
    let enable = format!(r"run_as --socket \\.\pipe\akdbx-alice relay enable --relay {RELAY}");
    assert!(lab.calls(&["run_as"]).contains(&enable));
    let command = format!(
        r#""{INSTALL}\lib\akdbx.exe" windows-service --socket \\.\pipe\akdbx-alice serve {VAULT} --client-sid {USER_SID} --relay --default-fill-route extension"#
    );
    assert_eq!(lab.command(), command);
    let trust = json!({"version": 1, "broker_sid": ACCOUNT_SID, "pipe": r"\\.\pipe\akdbx-alice",
                       "unlock_origin": ORIGIN});
    assert_eq!(lab.trust(), trust);
    let record = lab.record();
    assert_eq!((&record["completed"], &record["restart_pending"]), (&json!(true), &json!(false)));
    assert_eq!(record["task_before"], json!({"present": true, "enabled": true, "running": true}));
    assert_eq!((&record["vault_sddl"], &record["relay_url"]), (&json!(INHERITED), &json!(RELAY)));
    assert_eq!(record["service_command"], *command);
    assert!(result.has("next", "akdbx status"));
}

#[test]
fn the_programs_of_the_user_accept_the_trust_file() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let content = parse(Path::new("client.json"), USER_SID, lab.read(&Lab::trust_path()).as_bytes()).unwrap();
    assert_eq!((content.broker_sid.as_str(), content.pipe.as_str()), (ACCOUNT_SID, r"\\.\pipe\akdbx-alice"));
    assert_eq!(content.unlock_origin.as_deref(), Some(ORIGIN));
}

#[test]
fn a_second_run_changes_and_restarts_nothing() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let before = lab.record();
    let again = lab.again(&[]).ok();
    assert_eq!(again.lines("changes"), [""; 0]);
    let changing = ["write_", "start_", "stop_", "create_", "grant ", "revoke", "rename", "copy_file"];
    assert_eq!(lab.calls(&changing), [""; 0]);
    // The new password reaches the service at once.
    assert!(lab.place("set_password") < lab.place("set_service_password"));
    assert_eq!(lab.record(), before);
    let dry = lab.again(&["--dry-run"]).ok();
    assert_eq!(dry.lines("changes"), [""; 0]);
    assert!(dry.has("notes", "dry run cannot ask"));
}

#[test]
fn a_dry_run_shows_every_change_and_makes_none() {
    let lab = Lab::new();
    let result = lab.first(&["--dry-run"]).ok();
    assert_eq!(result.answer["origin"], "https://NEW-NAME.<relay>");
    for part in [
        "stop and disable",
        "create the local account",
        "install akdbx",
        "access to",
        "relay registration",
        "create the Windows service",
        "write the trust file",
        "start the service",
    ] {
        assert!(result.has("changes", part), "{part}");
    }
    assert!(lab.script.borrow().calls.is_empty());
    no_change(&lab);
    // A run that an entry is missing for shows only that.
    lab.first(&[]).ok();
    let backup = sync(r".vault.kdbx.akdbx-backups\one.kdbx");
    lab.change_node(&backup, |node| node.entries.clear());
    let result = lab.again(&["--dry-run"]).ok();
    assert_eq!(result.lines("changes").len(), 1);
    assert!(result.has("changes", "access to") && lab.entry(&backup).is_none());
}

#[test]
fn what_cannot_work_is_refused_before_any_change() {
    let check = |words: &[&str], change: &dyn Fn(&mut Script), part: &str| {
        let lab = Lab::new();
        lab.set(change);
        lab.first(words).refused(part);
        no_change(&lab);
    };
    let nothing = |_: &mut Script| {};
    check(&["--access", "tailscale"], &nothing, "Tailscale access cannot be isolated");
    check(&["--tailnet-port", "9443"], &nothing, "Tailscale access cannot be isolated");
    check(&["--user", r"PC\nobody"], &nothing, r#"no user "PC\nobody""#);
    check(&["--user", r"PC\staff"], &nothing, "is not a user account");
    check(&["--wheel", "none.whl"], &nothing, "is not a file");
    check(&["--keyfile", "none.keyx"], &nothing, "must be the key file itself");
    check(&["--keyfile", "Sync"], &nothing, "is a folder, not the key file");
    check(&[], &|script| script.elevated = false, "run akdbx isolate as an administrator");
    check(&[], &|script| script.profiles.clear(), "has no profile on this computer");
    check(&[], &|script| script.task.as_mut().unwrap().running = false, "outside its logon task");
    let lab = Lab::new();
    lab.change_node(r"C:\Users\alice\Sync", |node| node.is_link = true);
    lab.first(&[]).refused("no link in a folder above it");
    no_change(&lab);
    lab.file(r"C:\Users\alice\top.kdbx", "kdbx");
    lab.first(&["--vault", r"~\top.kdbx"]).refused("folder of its own");
    no_change(&lab);
}

#[test]
fn an_account_or_a_service_of_somebody_else_is_refused() {
    let lab = Lab::new();
    let account = |comment: &str| Account {
        sid: OTHER_SID.to_owned(),
        comment: comment.to_owned(),
        password: "x".to_owned(),
    };
    lab.set(|script| script.accounts.insert(ACCOUNT.to_owned(), account("my own")));
    lab.first(&[]).refused("the account akdbx-alice exists and was not made by akdbx isolate");
    lab.set(|script| script.accounts.clear());
    lab.set(|script| script.services.insert(ACCOUNT.to_owned(), theirs("mine")));
    lab.first(&[]).refused("the service akdbx-alice exists and was not made by akdbx isolate");
    assert!(lab.task().running && !lab.exists(r"C:\Program Files\akdbx"));
}

fn theirs(description: &str) -> Registered {
    Registered {
        command: "theirs".to_owned(),
        description: description.to_owned(),
        state: State::Running,
        password: "x".to_owned(),
    }
}

/// The broker of another desktop user with the same short name.
fn add_other_broker(lab: &Lab, sid: &str) {
    lab.set(|script| {
        let account = Account {
            sid: OTHER_SID.to_owned(),
            comment: format!(r"akdbx broker of CORP\alice ({sid}, {ACCOUNT_MARKER})"),
            password: "x".to_owned(),
        };
        script.accounts.insert(ACCOUNT.to_owned(), account);
        script
            .services
            .insert(ACCOUNT.to_owned(), theirs(&format!("akdbx broker of alice, {SERVICE_MARKER}")));
    });
}

fn is_other_broker_untouched(lab: &Lab) -> bool {
    let script = lab.script.borrow();
    let service = &script.services[ACCOUNT];
    service.command == "theirs" && service.state == State::Running && script.accounts[ACCOUNT].password == "x"
}

#[test]
fn the_broker_of_another_user_with_the_same_short_name_is_left_alone() {
    // The second SID only starts like that of this user.
    for sid in ["S-1-5-21-7-7-7-1001", "S-1-5-21-1-2-3-10010"] {
        let lab = Lab::new();
        add_other_broker(&lab, sid);
        let name = digest_name(USER_SID);
        assert_eq!(lab.first(&[]).ok().answer["account"], *name);
        assert_eq!(lab.trust()["pipe"], format!(r"\\.\pipe\{name}"));
        assert!(lab.script.borrow().accounts[&name].comment.contains(USER_SID));
        assert_eq!(lab.again(&[]).ok().answer["account"], *name);
        assert!(is_other_broker_untouched(&lab));
    }
}

#[test]
fn a_run_that_stopped_before_its_account_leaves_the_broker_of_another_user_alone() {
    for then in ["run", "undo", "new vault"] {
        let lab = Lab::new();
        lab.set(|script| script.fail = Some("create_account".to_owned()));
        lab.first(&[]).failed();
        lab.set(|script| script.fail = None);
        let record = lab.record();
        assert_eq!((&record["account"], &record["account_sid"]), (&json!(ACCOUNT), &Value::Null));
        add_other_broker(&lab, "S-1-5-21-7-7-7-1001");
        let sinks = format!(r"{INSTALL}\sinks.json");
        lab.file(&sinks, r#"{"theirs": true}"#);
        if then == "undo" {
            let result = lab.undo().ok();
            assert!(result.has("notes", "another user") && !result.has("next", ACCOUNT));
        } else {
            let other = r"C:\Users\alice\Other\second.kdbx";
            lab.file(other, "kdbx");
            let vault = if then == "run" { VAULT } else { other };
            let result = lab.first(&["--vault", vault]).ok();
            assert_eq!(result.answer["account"], *digest_name(USER_SID));
            assert_eq!(lab.record()["account"], *digest_name(USER_SID));
        }
        assert!(is_other_broker_untouched(&lab) && lab.read(&sinks) == r#"{"theirs": true}"#, "{then}");
    }
}

#[test]
fn a_name_that_does_not_fit_becomes_a_digest() {
    assert_eq!(account_name("Alice", USER_SID), ACCOUNT);
    // The name must not end like the capture pipe or the SSH agent pipe of another broker.
    for name in [
        "Alice Smith",
        "a.b",
        "averyveryverylongname",
        "",
        "\u{c4}nne",
        "dev-capture",
        "Dev-Capture",
        "capture",
        "Capture",
        "alice-ssh",
        "Alice-SSH",
    ] {
        let digest = &sha256_hex(USER_SID.as_bytes())[..12];
        assert_eq!(account_name(name, USER_SID), format!("akdbx-{digest}"), "{name}");
    }
    for name in ["akdbx-alice", "akdbx-0123456789ab"] {
        assert!(is_recorded_account(name));
    }
    for name in ["alice", "akdbx-", "akdbx-Alice", r"akdbx-..\x", "akdbx-averyveryverylongname"] {
        assert!(!is_recorded_account(name), "{name}");
    }
}

#[test]
fn a_rerun_keeps_the_broker_of_the_record_after_a_rename_of_the_user() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    lab.set(|script| script.user = r"PC\alicia");
    assert_eq!(lab.again(&[]).ok().answer["account"], ACCOUNT);
    assert_eq!(lab.record()["account"], ACCOUNT);
}

#[test]
fn a_logon_task_of_somebody_else_is_left_alone() {
    for (user, description, part) in [
        (r"PC\bob", SETUP_TASK, r"belongs to PC\bob, not PC\alice"),
        (r"PC\alice", "my own backup job", "was not made by akdbx setup"),
    ] {
        let lab = Lab::new();
        let task = Logon { enabled: true, running: true, user, description };
        lab.set(|script| (script.task, script.pipes) = (Some(task.clone()), Vec::new()));
        assert!(lab.first(&[]).ok().has("notes", part));
        lab.undo().ok();
        assert_eq!(lab.task(), task);
    }
}

#[test]
fn an_administrator_gets_advice_about_elevation() {
    let lab = Lab::new();
    lab.set(|script| script.administrator = true);
    assert!(lab.first(&[]).ok().has("notes", "\"Always notify\""));
    lab.set(|script| script.always_notifies = true);
    let result = lab.again(&[]).ok();
    assert!(result.has("notes", "is an administrator") && !result.has("notes", "Always notify"));
}

#[test]
fn a_link_among_the_akdbx_files_stops_the_run() {
    let lab = Lab::new();
    let link = sync(".vault.kdbx.akdbx-backups");
    lab.change_node(&link, |node| node.is_link = true);
    lab.first(&[]).refused("is a link or leads to another place; nothing was changed there");
    assert!(lab.entry(&link).is_none() && !lab.record()["granted"].as_array().unwrap().is_empty());
}

#[test]
fn a_refusal_of_the_relay_leaves_a_record_that_undo_reverses() {
    let lab = Lab::new();
    lab.change_relay(json!({"ok": false, "error": "synthetic relay refusal"}));
    lab.first(&[]).refused("synthetic relay refusal");
    lab.first(&[]).refused("with --undo");
    assert!(lab.script.borrow().services.is_empty() && !lab.entries().is_empty());
    lab.undo().ok();
    assert!(lab.task().enabled && lab.task().running && lab.entries().is_empty());
}

#[test]
fn a_first_registration_that_stopped_is_resumed_at_the_same_relay() {
    let lab = Lab::new();
    lab.change_relay(json!({"ok": false, "error": "the certificate request failed"}));
    lab.first(&["--relay-url", RELAY]).refused("certificate request failed");
    assert_eq!(lab.record()["relay_url"], RELAY);
    lab.change_relay(json!({"ok": true, "error": null}));
    lab.run(&[]).ok();
    assert!(lab.calls(&["run_as"])[0].ends_with(&format!(" --relay {RELAY}")));
}

#[test]
fn a_refused_change_of_the_relay_keeps_the_broker_and_its_relay() {
    let lab = Lab::new();
    // The default relay: the record names none.
    lab.first(&[]).ok();
    lab.change_relay(json!({"ok": false, "error": "this broker is registered with another relay"}));
    lab.again(&["--relay-url", RELAY]).refused("registered with");
    assert_eq!(lab.record()["relay_url"], Value::Null);
    assert_eq!(lab.calls(&["stop_service"]), [""; 0]);
    lab.change_relay(json!({"ok": true, "error": null}));
    lab.again(&[]).ok();
    assert!(!lab.calls(&["run_as"])[0].contains("--relay"));
}

#[test]
fn a_new_relay_port_goes_into_the_trust_file() {
    let lab = Lab::new();
    let moved = "https://abcdefghijkl.relay.test:9443";
    lab.set(|script| script.saved_origin = moved.to_owned());
    assert_eq!(lab.first(&[]).ok().answer["origin"], moved);
    assert_eq!(lab.trust()["unlock_origin"], moved);
}

#[test]
fn a_service_that_stops_at_its_start_shows_its_log() {
    let lab = Lab::new();
    lab.set(|script| script.started = State::Stopped);
    let log = r"C:\Users\akdbx-alice\AppData\Local\akdbx\service.log";
    lab.file(log, "akdbx service: the broker is starting\nrefusing to start: synthetic\n");
    lab.first(&[]).refused(
        "stopped: akdbx service: the broker is starting | refusing to start: synthetic (see akdbx-alice's",
    );
    assert_eq!(lab.record()["restart_pending"], true);
    lab.set(|script| script.started = State::Changing);
    lab.again(&[]).refused("did not start within 150 seconds");
    lab.set(|script| script.started = State::Running);
    assert_eq!(lab.again(&[]).ok().lines("changes"), ["restart the service akdbx-alice"]);
}

#[test]
fn the_broker_account_must_be_able_to_open_the_vault() {
    let lab = Lab::new();
    lab.set(|script| script.location = None);
    let text = "the broker account cannot open the vault or its key file: PermissionError: no access";
    lab.first(&[]).refused(text);
    assert!(lab.script.borrow().services.is_empty());
    lab.set(|script| script.location = Some("no free space"));
    assert!(lab.first(&[]).ok().has("notes", "can open the vault but not save it: no free space"));
}

#[test]
fn a_new_vault_gives_the_old_one_back_first() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let other = r"C:\Users\alice\Other\second.kdbx";
    lab.file(other, "kdbx");
    lab.again(&["--vault", other]).ok();
    let entries = [PROFILE, r"C:\Users\alice\Other", other];
    assert_eq!((lab.entries(), &lab.record()["vault"]), (entries.map(str::to_owned).to_vec(), &json!(other)));
}

#[test]
fn a_new_key_file_keeps_the_vault_with_the_broker() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let merge = sync(".vault.kdbx.akdbx-merge-2");
    lab.folder(&merge);
    lab.own(&merge, ACCOUNT_SID);
    lab.own(VAULT, ACCOUNT_SID);
    let (one, two) = (r"C:\Users\alice\Keys\one.keyx", r"C:\Users\alice\Keys\two.keyx");
    lab.file(one, "key");
    lab.file(two, "key");
    lab.again(&["--keyfile", one]).ok();
    assert!(lab.calls(&["set_security"]).is_empty());
    assert_eq!((lab.node(&merge).owner, lab.node(VAULT).owner), (ACCOUNT_SID.into(), ACCOUNT_SID.into()));
    assert_eq!(lab.entry(one), Some((rights::READ, false)));
    assert_eq!(lab.entry(r"C:\Users\alice\Keys"), Some((rights::READ_EXECUTE, false)));
    assert_eq!(lab.record()["vault_sddl"], INHERITED);
    assert!(lab.command().ends_with(&format!("--keyfile {one}")));
    // The entry on the first key file goes, also when the run that names the second one stops before.
    lab.set(|script| script.fail = Some("set_password".to_owned()));
    lab.again(&["--keyfile", two]).failed();
    lab.set(|script| script.fail = None);
    assert_eq!(lab.record()["keyfile"], two);
    let result = lab.again(&["--keyfile", two]).ok();
    assert!(result.has("changes", &format!("no longer need away ({one})")));
    assert!(lab.entry(one).is_none() && lab.entry(two) == Some((rights::READ, false)));
    // Without a key file its folder goes too; the folders of the vault stay.
    lab.again(&["--no-keyfile"]).ok();
    assert!(lab.entry(two).is_none() && lab.entry(r"C:\Users\alice\Keys").is_none());
    assert!(lab.entry(PROFILE).is_some() && !lab.command().contains("--keyfile"));
    let record = lab.record();
    assert!(!record["granted"].as_array().unwrap().iter().any(|item| item[1] == "key"));
    lab.undo().ok();
    assert_eq!(lab.node(VAULT).sddl, INHERITED);
}

#[test]
fn the_same_files_in_other_capitals_change_nothing() {
    let lab = Lab::new();
    lab.file(r"C:\Users\alice\Keys\one.keyx", "key");
    lab.first(&["--keyfile", r"~\Keys\one.keyx"]).ok();
    let (record, command, entries) = (lab.record(), lab.command(), lab.entries());
    let again = [&["--vault", &VAULT.to_uppercase()], &["--keyfile", r"C:\USERS\ALICE\KEYS\ONE.KEYX"][..]];
    assert_eq!(lab.again(&again.concat()).ok().lines("changes"), [""; 0]);
    assert_eq!((lab.record(), lab.command(), lab.entries()), (record, command, entries));
}

#[test]
fn a_vault_whose_name_only_looks_the_same_is_another_vault() {
    let lab = Lab::new();
    let vaults = [sync("\u{39c}\u{391}\u{3a3}.kdbx"), sync("\u{3bc}\u{3b1}\u{3c3}.kdbx")];
    let other = sync("\u{3bc}\u{3b1}\u{3c2}.kdbx");
    lab.file(&vaults[1], "one");
    lab.file(&other, "two");
    for vault in &vaults {
        // The same file keeps the spelling of the first run.
        lab.first(&["--vault", vault]).ok();
        assert_eq!(lab.record()["vault"], *vaults[0]);
    }
    lab.first(&["--vault", &other]).ok();
    assert!(lab.record()["vault"] == *other && lab.command().contains(&other));
}

#[test]
fn a_saved_key_file_goes_only_with_its_own_vault() {
    let lab = Lab::new();
    // The Kelvin sign and the letter k are two files.
    let (saved, other, key) = (sync("\u{212a}.kdbx"), sync("k.kdbx"), sync("one.keyx"));
    for path in [&saved, &other, &key] {
        lab.file(path, "data");
    }
    lab.file(SETUP_ANSWERS, json!({"vault": saved, "keyfile": key}).to_string());
    lab.first(&["--vault", &other]).ok();
    assert_eq!(lab.record()["keyfile"], Value::Null);
    lab.first(&["--vault", &saved]).ok();
    assert_eq!(lab.record()["keyfile"], *key);
}

#[test]
fn the_answers_of_setup_are_used_or_named() {
    let lab = Lab::new();
    lab.file(SETUP_ANSWERS, json!({"vault": VAULT, "access": "local", "ssh_agent": true}).to_string());
    let result = lab.run(&["--wheel", &wheel_path(crate::VERSION)]).ok();
    assert!(result.has("notes", "akdbx setup chose local access; the isolated broker uses the relay"));
    assert_eq!(result.answer["ssh_auth_sock"], r"\\.\pipe\akdbx-alice-ssh");
    let lab = Lab::new();
    lab.file(SETUP_ANSWERS, "no json");
    assert!(lab.first(&[]).ok().has("notes", "are not used"));
    Lab::new().run(&[]).refused("name the vault with --vault (akdbx setup saved none for this user)");
}

#[test]
fn thousands_of_backups_keep_the_record_small() {
    let lab = Lab::new();
    for index in 0..500 {
        lab.file(&sync(&format!(".vault.kdbx.akdbx-backup-{index:032x}")), "");
        lab.file(&sync(&format!(".vault.kdbx.akdbx-commit-{index:032x}.json")), "");
    }
    lab.first(&[]).ok();
    assert_eq!(lab.entries().len(), 1006);
    assert!(lab.read(&Lab::record_path()).len() < 8192);
    lab.undo().ok();
    assert_eq!(lab.entries(), [""; 0]);
}

#[test]
fn a_record_that_would_be_too_large_is_not_written() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let mut record = lab.record();
    record["relay_url"] = "x".repeat(STATE_LIMIT - 2000).into();
    lab.file(&Lab::record_path(), record.to_string());
    let before = lab.read(&Lab::record_path());
    let vault = format!(r"C:\Users\alice\{}\v.kdbx", "z".repeat(1000));
    lab.file(&vault, "kdbx");
    lab.again(&["--vault", &vault]).refused("would be larger than 65536 bytes; nothing more changes");
    assert_eq!(lab.read(&Lab::record_path()), before);
}

#[test]
fn a_record_that_others_can_change_or_that_is_unknown_is_refused() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let path = WinPath::new(&Lab::record_path());
    lab.set(|script| script.problems.push(path));
    lab.undo().refused("must belong to the system or Administrators");
    lab.set(|script| script.problems.clear());
    let mut record = lab.record();
    record["version"] = 2.into();
    for text in [record.to_string(), "[]".to_owned(), "{".to_owned()] {
        lab.file(&Lab::record_path(), text);
        lab.undo().refused("is not a record of this version of akdbx isolate");
    }
    assert!(!lab.entries().is_empty());
}

#[test]
fn the_files_of_a_vault_match_as_the_file_system_compares_names() {
    let lab = Lab::new();
    // The final sigma and the sigma have the same upper case, not the same lower case.
    let (vault, lock) = (r"C:\Users\alice\G\σ.kdbx", r"C:\Users\alice\G\.ς.kdbx.akdbx.lock");
    lab.file(vault, "kdbx");
    lab.file(lock, "");
    lab.first(&["--vault", vault]).ok();
    assert_eq!(lab.entry(lock), Some((rights::FULL, false)));
}

#[test]
fn an_entry_of_the_vault_folder_must_reach_the_files_below() {
    let lab = Lab::new();
    lab.change_node(r"C:\Users\alice\Sync", |node| {
        node.entries.insert(ACCOUNT_SID.to_owned(), (rights::MODIFY, false));
    });
    lab.first(&[]).ok();
    assert_eq!(lab.entry(r"C:\Users\alice\Sync"), Some((rights::MODIFY, true)));
}

// ----- the programs

#[test]
fn a_folder_that_an_earlier_run_left_must_go_first() {
    let lab = Lab::new();
    let left = format!(r"{INSTALL}\lib.new");
    lab.file(&format!(r"{left}\akdbx.exe"), "old");
    lab.set(|script| script.stuck = Some(WinPath::new(&left)));
    lab.first(&[]).refused("is left from an earlier run and cannot be removed");
    assert_eq!(lab.calls(&["create_file"]), [""; 0]);
    lab.set(|script| script.stuck = None);
    lab.first(&[]).ok();
    assert_eq!(lab.names_in(INSTALL), ["lib"]);
}

#[test]
fn programs_that_others_can_change_are_not_used() {
    let lab = Lab::new();
    let program = WinPath::new(&format!(r"{INSTALL}\lib\akdbx.exe"));
    lab.set(|script| script.problems.push(program.clone()));
    lab.first(&[]).refused("the install must be in folders that only administrators can change");
    assert_eq!(lab.calls(&["run", "write_service"]), [""; 0]);
    lab.set(|script| script.problems.clear());
    lab.first(&[]).ok();
    // This administrator does not run such a program to ask for its version either.
    lab.set(|script| script.problems.push(program));
    let result = lab.again(&["--dry-run"]).ok();
    assert!(result.has("changes", "release wheel (checked against SHA256SUMS)"));
    assert_eq!(lab.calls(&["run "]), [""; 0]);
}

#[test]
fn the_release_wheel_must_match_its_sums() {
    let lab = Lab::new();
    let (name, data) = (wheel_name(crate::VERSION), wheel_bytes(crate::VERSION));
    let release =
        format!("https://github.com/7bgsbm749g-boop/akdbx-rs/releases/download/v{}", crate::VERSION);
    let serve = |sum: &str| {
        lab.set(|script| {
            script.downloads.insert(format!("{release}/SHA256SUMS"), format!("{sum}  {name}\n").into());
            script.downloads.insert(format!("{release}/{name}"), data.clone());
        });
    };
    serve(&"0".repeat(64));
    lab.run(&["--vault", VAULT]).refused("does not match the release SHA256SUMS; nothing was installed");
    no_change(&lab);
    serve(&sha256_hex(&data));
    lab.run(&["--vault", VAULT]).ok();
    assert_eq!(lab.read(&format!(r"{INSTALL}\lib\akdbx.exe")), format!("akdbx {}\n", crate::VERSION));
}

#[test]
fn a_run_after_an_update_replaces_the_programs_and_restarts_the_broker() {
    let lab = Lab::new();
    let old = wheel_path("0.90.0");
    lab.file(&old, wheel_bytes("0.90.0"));
    lab.first(&["--wheel", &old]).ok();
    let result = lab.first(&[]).ok();
    assert!(
        result.has("changes", "install akdbx for akdbx-alice")
            && result.has("changes", "restart the service")
    );
    // The broker stops before its programs move.
    assert!(
        lab.place("create_file") < lab.place("stop_service")
            && lab.place("stop_service") < lab.place("rename")
    );
    assert_eq!(lab.names_in(INSTALL), ["lib"]);
    assert_eq!(lab.read(&format!(r"{INSTALL}\lib\akdbx.exe")), format!("akdbx {}\n", crate::VERSION));
}

//! `--vault-place move`: the copy of the broker account, and the way back.

use super::*;

const COPY: &str = r"C:\Users\akdbx-alice\vault\vault.kdbx";
const KEY: &str = r"C:\Users\alice\vault.key";
const REMINDER: &str = "Merge and admission sources and snapshot folders";

fn copied(name: &str) -> String {
    format!(r"C:\Users\akdbx-alice\vault\{name}")
}

/// A lab with a merge record and a snapshot locator of the user's own broker.
fn with_merge() -> Lab {
    let lab = Lab::new();
    lab.file(&sync(r".vault.kdbx.akdbx-merge-0123\receipt.json"), "saved");
    lab.file(&sync(".vault.kdbx.akdbx-admission.json"), "{}");
    lab
}

/// The vaults of the user that `--undo` kept beside the returned one.
fn kept(lab: &Lab) -> Vec<String> {
    let mut names = lab.names_in(r"C:\Users\alice\Sync");
    names.retain(|name| name.starts_with("vault.before-akdbx-undo-") && name.ends_with(".kdbx"));
    names
}

#[test]
fn a_move_copies_the_vault_the_key_file_and_the_merge_records() {
    let lab = with_merge();
    lab.file(KEY, "synthetic key file");
    let result = lab.first(&["--keyfile", KEY, "--vault-place", "move"]).ok();
    assert_eq!(result.answer["served_vault"], COPY);
    // Not the lock, the backups or the other files of the folder.
    let names = [".vault.kdbx.akdbx-admission.json", ".vault.kdbx.akdbx-merge-0123", "vault.kdbx"];
    assert_eq!(lab.names_in(r"C:\Users\akdbx-alice\vault"), names);
    let key = r"C:\Users\akdbx-alice\key\vault.key";
    assert_eq!((lab.read(COPY), lab.read(key)), ("kdbx".to_owned(), "synthetic key file".to_owned()));
    assert_eq!(lab.read(&copied(r".vault.kdbx.akdbx-merge-0123\receipt.json")), "saved");
    let file = format!("O:{ACCOUNT_SID}D:P(A;;FA;;;{ACCOUNT_SID})(A;;FA;;;SY)(A;;FA;;;BA)");
    assert_eq!(lab.node(COPY).sddl, file);
    let folder = format!("O:{ACCOUNT_SID}D:P(A;OICI;FA;;;{ACCOUNT_SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    assert_eq!(lab.node(r"C:\Users\akdbx-alice\vault").sddl, folder);
    assert!(lab.entries().is_empty() && lab.read(VAULT) == "kdbx");
    assert!(lab.command().contains(&format!(" serve {COPY} ")));
    assert!(lab.command().ends_with(&format!(" --keyfile {key}")));
    let start = format!("copy {VAULT} and {KEY} and its merge records into ");
    assert!(result.has("changes", &start) && lab.record()["moved"] == true);
    // The vault comes last: its copy marks a complete move.
    assert!(lab.calls(&["copy_file"]).last().unwrap().ends_with(COPY));
    // Both files change; the next run keeps the copy.
    lab.file(COPY, "the broker saved this");
    lab.file(VAULT, "the user edited this");
    let again = lab.again(&["--keyfile", KEY]).ok();
    assert_eq!((again.lines("changes").len(), &again.answer["vault_place"]), (0, &json!("move")));
    assert_eq!(lab.read(COPY), "the broker saved this");
}

#[test]
fn a_dry_run_of_a_move_copies_nothing() {
    let lab = Lab::new();
    let result = lab.first(&["--vault-place", "move", "--dry-run"]).ok();
    assert!(
        result
            .has("changes", &format!("copy {VAULT} and its merge records into <the profile of akdbx-alice>"))
    );
    assert!(lab.script.borrow().calls.is_empty() && !lab.exists(r"C:\Users\akdbx-alice"));
}

#[test]
fn a_moved_vault_can_be_in_the_users_folder() {
    let lab = Lab::new();
    let vault = r"C:\Users\alice\top.kdbx";
    lab.file(vault, "kdbx");
    lab.first(&["--vault", vault]).refused("or use --vault-place move");
    lab.first(&["--vault", vault, "--vault-place", "move"]).ok();
    assert_eq!(lab.read(&copied("top.kdbx")), "kdbx");
}

#[test]
fn undo_copies_the_vault_of_the_broker_back() {
    let lab = with_merge();
    let own = format!("O:{USER_SID}D:(A;;FA;;;{USER_SID})(A;;FA;;;SY)");
    lab.change_node(VAULT, |node| node.set(&own));
    lab.first(&["--vault-place", "move"]).ok();
    lab.file(COPY, "the broker saved this");
    lab.file(&copied(".vault.kdbx.akdbx-backup-77"), "backup");
    lab.file(&copied(r".vault.kdbx.akdbx-merge-0123\receipt.json"), "merged");
    lab.file(&copied(r".vault.kdbx.akdbx-merge-4567\receipt.json"), "new");
    lab.file(VAULT, "the user edited this");
    let result = lab.undo().ok();
    assert!(result.has("changes", &format!("copy the broker's vault {COPY}")));
    // The returned vault keeps the access list of the user's file, which stays beside it.
    assert_eq!((lab.read(VAULT), lab.node(VAULT).sddl), ("the broker saved this".to_owned(), own.clone()));
    let [aside] = &kept(&lab)[..] else { panic!("one file") };
    assert_eq!(
        (lab.read(&sync(aside)), lab.node(&sync(aside)).sddl),
        ("the user edited this".to_owned(), own)
    );
    assert!(result.has("notes", "differed from the broker's vault"));
    let (old, new) = (sync(".vault.kdbx.akdbx-merge-0123"), sync(".vault.kdbx.akdbx-merge-4567"));
    assert_eq!(lab.read(&format!(r"{old}\receipt.json")), "merged");
    assert_eq!(lab.read(&format!(r"{new}\receipt.json")), "new");
    assert_eq!(lab.read(&sync(".vault.kdbx.akdbx-backup-77")), "backup");
    // An administrator who is not the user can fill the merge folders of the user.
    let administrators = [("S-1-5-32-544".to_owned(), (rights::FULL, false))].into();
    assert_eq!(lab.node(&old).entries, administrators);
    assert_eq!(lab.node(&new).sddl, format!("{PRIVATE_FOLDER}(A;OICI;FA;;;BA)"));
    assert_eq!(lab.node(&format!(r"{new}\receipt.json")).sddl, PRIVATE_FILE);
    assert_eq!(lab.node(&sync(".vault.kdbx.akdbx-backup-77")).owner, USER_SID);
}

#[test]
fn an_undo_that_stopped_after_the_copy_gives_the_first_access_list_back() {
    let own = format!("O:{USER_SID}D:(A;;FA;;;{USER_SID})(A;;FA;;;SY)");
    for is_gone in [false, true] {
        let lab = Lab::new();
        lab.change_node(VAULT, |node| node.set(&own));
        lab.first(&["--vault-place", "move"]).ok();
        lab.file(COPY, "the broker saved this");
        if is_gone {
            lab.remove(VAULT);
        }
        // Without a file of the user the returned vault is private.
        let expected = if is_gone { PRIVATE_FILE } else { &own };
        lab.set(|script| script.fail_named = Some(WinPath::new(VAULT)));
        lab.undo().failed();
        let record = lab.record();
        assert_eq!((&record["return_sddl"], &record["given_back"]), (&json!(expected), &Value::Null));
        lab.set(|script| script.fail_named = None);
        lab.undo().ok();
        assert_eq!(
            (lab.read(VAULT).as_str(), lab.node(VAULT).sddl.as_str()),
            ("the broker saved this", expected)
        );
    }
}

#[test]
fn undo_leaves_an_unchanged_vault_as_it_is() {
    let lab = Lab::new();
    lab.first(&["--vault-place", "move"]).ok();
    lab.undo().ok();
    assert!(lab.calls(&["copy_file"]).is_empty() && kept(&lab).is_empty());
}

#[test]
fn a_retry_of_undo_does_not_copy_the_vault_again() {
    let lab = Lab::new();
    lab.first(&["--vault-place", "move"]).ok();
    lab.file(COPY, "the broker saved this");
    lab.set(|script| script.task_stops = true);
    lab.undo().refused("did not keep running after its start");
    assert_eq!(
        (lab.read(VAULT), &lab.record()["given_back"]),
        ("the broker saved this".to_owned(), &json!(true))
    );
    lab.file(VAULT, "later work");
    lab.set(|script| script.task_stops = false);
    lab.undo().ok();
    assert_eq!(lab.read(VAULT), "later work");
}

#[test]
fn undo_stops_when_the_vault_of_the_broker_is_gone() {
    let lab = Lab::new();
    lab.first(&["--vault-place", "move"]).ok();
    let vault = lab.node(COPY);
    lab.remove(COPY);
    lab.undo().refused("is gone or a link; nothing was copied back");
    lab.file(COPY, vault.data.unwrap());
    lab.change_node(VAULT, |node| node.is_link = true);
    lab.undo().refused("is a link or leads to another place; nothing was copied back");
}

#[test]
fn a_move_that_stopped_before_the_vault_gives_nothing_back() {
    let lab = Lab::new();
    lab.set(|script| script.fail = Some(format!("copy_file {VAULT}")));
    lab.first(&["--vault-place", "move"]).failed();
    assert_eq!(lab.record()["moved"], false);
    lab.set(|script| script.fail = None);
    lab.file(VAULT, "the user edited this");
    let result = lab.undo().ok();
    assert!(result.has("next", "The vault was not moved: ") && lab.read(VAULT) == "the user edited this");
    assert_eq!(lab.calls(&["set_security", "revoke", "copy_file", "rename"]), [""; 0]);
}

#[test]
fn another_place_gives_the_earlier_one_back_first() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    let moved = lab.again(&["--vault-place", "move"]).ok();
    assert!(moved.lines("changes")[0].starts_with("stop akdbx-alice and give "));
    // The change took the access of the account to other folders away.
    assert!(moved.has("next", REMINDER));
    assert!(lab.entries().is_empty() && lab.record()["granted"] == json!([]));
    lab.file(COPY, "the broker saved this");
    let kept = lab.again(&["--vault-place", "keep"]).ok();
    assert_eq!(
        (lab.read(VAULT), &lab.record()["moved"]),
        ("the broker saved this".to_owned(), &json!(false))
    );
    assert!(!lab.entries().is_empty() && lab.command().contains(&format!(" serve {VAULT} ")));
    assert_eq!(kept.answer["vault_place"], "keep");
}

#[test]
fn the_reminder_of_another_place_outlives_a_run_that_stops() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    lab.set(|script| script.fail = Some(format!("copy_file {VAULT}")));
    lab.again(&["--vault-place", "move"]).failed();
    lab.set(|script| script.fail = None);
    let retried = lab.again(&[]).ok();
    assert!(retried.answer["vault_place"] == "move" && retried.has("next", REMINDER));
    assert!(!lab.again(&[]).ok().has("next", REMINDER));
}

#[test]
fn undo_stops_when_a_file_is_in_the_place_of_a_merge_record() {
    let lab = with_merge();
    lab.first(&["--vault-place", "move"]).ok();
    lab.file(COPY, "the broker saved this");
    let merge = sync(".vault.kdbx.akdbx-merge-0123");
    lab.remove(&merge);
    lab.file(&merge, "in the way");
    lab.undo().refused("is in the place of the merge record");
    assert_eq!(lab.record()["given_back"], Value::Null);
    lab.remove(&merge);
    lab.undo().ok();
    assert_eq!(lab.read(&format!(r"{merge}\receipt.json")), "saved");
    assert_eq!(lab.read(VAULT), "the broker saved this");
}

#[test]
fn a_new_move_keeps_the_earlier_copies_aside() {
    let lab = Lab::new();
    lab.file(KEY, "synthetic key file");
    lab.first(&["--keyfile", KEY, "--vault-place", "move"]).ok();
    let other = r"C:\Users\alice\Other\other.kdbx";
    lab.file(other, "other kdbx");
    let words = ["--vault", other, "--no-keyfile"];
    let planned = lab.again(&[&words[..], &["--dry-run"]].concat()).ok();
    assert!(planned.has("changes", r"; keep the earlier copy C:\Users\akdbx-alice\key as key.previous-"));
    let result = lab.again(&words).ok();
    assert!(result.has("notes", "the earlier copy in"));
    // Both have the same time, and a vault without a key file has no key folder.
    let names = lab.names_in(r"C:\Users\akdbx-alice");
    let [key, vault, earlier] = &names[..] else { panic!("{names:?}") };
    let stamp = key.strip_prefix("key.previous-").unwrap();
    assert_eq!((vault.as_str(), earlier.as_str()), ("vault", &*format!("vault.previous-{stamp}")));
    assert_eq!(lab.read(&copied("other.kdbx")), "other kdbx");
    assert!(!lab.command().contains("--keyfile"));
}

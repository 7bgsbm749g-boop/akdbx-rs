use super::*;
use crate::testing::MASTER;
use akdbx_kdbx::{Cipher, Kdf, NewEntry};
use chrono::{TimeDelta, Utc};

const PROCESSOR: &str = "https://pay.processor.test";

fn vault() -> Vault {
    Vault::create(Some(MASTER), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap()
}

fn add_list(vault: &mut Vault, notes: &str, age: i64) -> Entry {
    let root = vault.root_group().unwrap();
    let entry =
        vault.add_entry(root, NewEntry { title: LIST_TITLE, notes: Some(notes), ..Default::default() });
    entry.set_field(vault, PROCESSOR_LIST, "v1", Some(false));
    entry.set_time(vault, "CreationTime", Utc::now() - TimeDelta::seconds(age));
    entry
}

#[test]
fn the_first_word_of_a_line_is_an_origin_or_nothing() {
    let notes = format!(
        "{LIST_HEADER}\n{PROCESSOR}  (approved 2026-12-08, first seen on https://shop.example.test)\nnot an origin\n\
         http://plain.processor.test\n{PROCESSOR}\r\n  https://b.processor.test\u{2028}https://c.processor.test"
    );
    assert_eq!(parse_notes(&notes), [PROCESSOR, "https://b.processor.test", "https://c.processor.test"]);
    let many: String = (0..300).map(|number| format!("https://p{number}.processor.test\n")).collect();
    assert_eq!(parse_notes(&many).len(), MAX_VAULT_ORIGINS);
    assert_eq!(parse_notes(&format!("{}{PROCESSOR}", "\n".repeat(4 * MAX_VAULT_ORIGINS))), [""; 0]);
}

#[test]
fn every_live_list_entry_counts_oldest_first() {
    let mut vault = vault();
    add_list(&mut vault, &format!("https://cards.second.test\n{PROCESSOR}"), 10);
    let oldest = add_list(&mut vault, PROCESSOR, 60);
    let deleted = add_list(&mut vault, "https://deleted.test", 90);
    let bin = vault.recycle_bin_or_create().unwrap();
    deleted.move_to(&mut vault, bin);
    assert_eq!(vault_origins(&vault), [PROCESSOR, "https://cards.second.test"]);
    assert_eq!(list_entry(&vault), Some(oldest));
}

#[test]
fn an_approval_replaces_only_the_old_header() {
    let mut vault = vault();
    let old = format!(
        "{}\n{OLD_HEADER_LINE}\n{PROCESSOR}  (my note)\nOne address per line. Mine.\n\n",
        LIST_HEADER.split_once('\n').unwrap().0
    );
    let entry = add_list(&mut vault, &old, 10);
    append_origin(
        &mut vault,
        "https://cards.other.test",
        "https://shop.example.test",
        "2026-12-21T00:00:00Z",
    )
    .unwrap();
    assert_eq!(
        entry.notes(&vault).unwrap(),
        format!(
            "{LIST_HEADER}\n{PROCESSOR}  (my note)\nOne address per line. Mine.\n\
             https://cards.other.test  (approved 2026-12-21, first seen on https://shop.example.test)"
        )
    );
    assert_eq!(entry.history(&vault).len(), 1);
    let again = append_origin(&mut vault, PROCESSOR, "https://shop.example.test", "2026-12-21T00:00:00Z");
    assert_eq!(again.err(), Some(Failure::from("this processor is already on your approved list")));
}

#[test]
fn a_full_list_takes_no_more() {
    let mut vault = vault();
    let many: String = (0..256).map(|number| format!("https://p{number}.processor.test\n")).collect();
    add_list(&mut vault, &many, 10);
    let full = append_origin(&mut vault, "https://pay.other.test", "https://shop.example.test", "2026-12-21");
    assert_eq!(full.err(), Some(Failure::from("your approved processor list is full")));
}

#[test]
fn a_submitters_file_limits_a_key_to_its_namespaces() {
    let text = "# comment\n\
        a namespaces=\"akdbx-card-processor\" ssh-ed25519 AAAA1 a comment\n\
        b namespaces=\"git\" ssh-ed25519 AAAA2\n\
        c cert-authority,namespaces=\"git,akdbx-card-processor\" ssh-ed25519 AAAA3\n\
        d ssh-ed25519 AAAA4\r\n\
        e ssh-ed25519\n";
    let expected = [("ssh-ed25519", "AAAA1"), ("ssh-ed25519", "AAAA3"), ("ssh-ed25519", "AAAA4")];
    assert_eq!(trusted_keys(text), HashSet::from(expected));
    assert_eq!(trusted_keys(SUBMITTERS).len(), 1);
}

#[test]
fn the_vault_has_one_readable_submission_key() {
    let mut vault = vault();
    assert_eq!(public_line(&vault), Ok(None));
    create_key(&mut vault).unwrap();
    let line = public_line(&vault).unwrap().unwrap();
    let entry = key_entry(&vault).unwrap().unwrap();
    assert!(entry.is_protected(&vault, KEY_PRIVATE));
    assert_eq!(
        entry.field(&vault, KEY_PUBLIC),
        Some(format!("{line} akdbx card processor submission key").as_str())
    );
    assert!(!is_trusted(&vault, SUBMITTERS) && is_trusted(&vault, &format!("me {line}\n")));
    assert_eq!(create_key(&mut vault), refuse("the vault already has a submission key"));
    entry.set_field(&mut vault, KEY_PRIVATE, "damaged", Some(true));
    assert_eq!(public_line(&vault), refuse("the submission key in the vault cannot be read"));
    let second = own_entry(&mut vault, KEY_TITLE, KEY_NOTES).unwrap();
    second.set_field(&mut vault, SUBMISSION_KEY, "v1", Some(false));
    let error = "the vault has two \"akdbx: card processor submission key\" entries; keep one in KeePassXC";
    assert_eq!(public_line(&vault), refuse(error));
    assert!(!is_trusted(&vault, &format!("me {line}\n")));
}

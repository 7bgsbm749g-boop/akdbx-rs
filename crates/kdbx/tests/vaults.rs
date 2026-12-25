//! Open, change and save synthetic vaults that PyKeePass and KeePassXC wrote.

use akdbx_kdbx::{Cipher, Error, Kdf, NewEntry, Vault, decode64, gunzip};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

fn hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn fixtures() -> Vec<(String, Vec<u8>, serde_json::Value)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut found: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|item| item.unwrap().path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "kdbx"))
        .map(|path| {
            let expected = serde_json::from_slice(&fs::read(path.with_extension("json")).unwrap()).unwrap();
            (path.display().to_string(), fs::read(&path).unwrap(), expected)
        })
        .collect();
    found.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(found.len(), 4);
    found
}

fn attachment(vault: &Vault, number: usize) -> Vec<u8> {
    if vault.version().0 >= 4 {
        return vault.inner_binaries().nth(number).unwrap().to_vec();
    }
    let doc = vault.doc();
    let node = doc
        .children_named(vault.meta("Binaries").unwrap(), "Binary")
        .find(|node| doc.attribute(*node, "ID") == Some(&number.to_string()))
        .unwrap();
    let data = decode64(doc.text(node).unwrap_or("")).unwrap();
    if doc.attribute(node, "Compressed") == Some("True") { gunzip(&data).unwrap().to_vec() } else { data }
}

fn check(name: &str, vault: &Vault, expected: &serde_json::Value) {
    assert_eq!(vault.entries().len() as u64, expected["entries"], "{name}");
    let entry = vault.entries().into_iter().find(|e| e.username(vault) == Some("user@example.test")).unwrap();
    assert_eq!(entry.title(vault), expected["title"].as_str(), "{name}");
    assert_eq!(entry.notes(vault), expected["notes"].as_str(), "{name}");
    assert_eq!(entry.password(vault), Some("changed"), "{name}");
    assert_eq!(entry.history(vault)[0].password(vault), expected["history_password"].as_str(), "{name}");
    let attachments: Vec<_> = entry
        .attachments(vault)
        .into_iter()
        .map(|(title, number)| serde_json::json!([title.unwrap(), hex(&attachment(vault, number.unwrap()))]))
        .collect();
    assert_eq!(serde_json::Value::from(attachments), expected["attachments"], "{name}");
}

#[test]
fn foreign_vaults_open_and_survive_a_save() {
    for (name, data, expected) in fixtures() {
        let password = expected["password"].as_str();
        let mut vault = Vault::open(&data, password, None).unwrap();
        assert_eq!(hex(&vault.doc().to_bytes()), expected["xml_sha256"], "{name}");
        check(&name, &vault, &expected);
        let (first, second) = (vault.save().unwrap(), vault.save().unwrap());
        assert_ne!(first, second);
        let (third, mut opened) = vault.save_and_open(&data).unwrap();
        check(&name, &opened, &expected);
        let (fourth, opened) = opened.save_and_open(&second).unwrap();
        check(&name, &opened, &expected);
        check(&name, &vault.open_related(&first, &[&opened]).unwrap(), &expected);
        for saved in [first, second, third, fourth] {
            check(&name, &Vault::open(&saved, password, None).unwrap(), &expected);
        }
    }
}

#[test]
fn a_wrong_password_and_every_damaged_part_are_refused() {
    for (name, data, expected) in fixtures() {
        let password = expected["password"].as_str();
        assert_eq!(Vault::open(&data, Some("wrong"), None).unwrap_err(), Error::Credentials, "{name}");
        assert_eq!(Vault::open(&data, None, None).unwrap_err(), Error::Credentials, "{name}");
        assert_eq!(Vault::open(&data, password, Some(b"key")).unwrap_err(), Error::Credentials, "{name}");
        assert_eq!(Vault::open(b"not a vault", password, None).unwrap_err(), Error::NotKeePass);
        for at in [data.len() - 40, data.len() / 2, 60] {
            let mut damaged = data.clone();
            damaged[at] ^= 1;
            assert!(Vault::open(&damaged, password, None).is_err(), "{name} at {at}");
        }
        for length in [0, 8, 12, 100, data.len() - 1] {
            assert!(Vault::open(&data[..length], password, None).is_err(), "{name} cut at {length}");
        }
    }
}

#[test]
fn a_new_vault_keeps_its_records_in_each_format() {
    let argon = Kdf::Argon2 { id: true, iterations: 1, memory: 1 << 16, parallelism: 1, version: 0x13 };
    for (major, cipher, kdf) in [
        (4, Cipher::ChaCha20, argon),
        (4, Cipher::Aes256, Kdf::Aes { rounds: 10 }),
        (3, Cipher::Twofish, Kdf::Aes { rounds: 10 }),
    ] {
        let mut vault = Vault::create(Some("a"), Some(b"key"), cipher, kdf, major).unwrap();
        let root = vault.root_group().unwrap();
        let group = vault.add_group(root, "Sites");
        let fields = NewEntry { title: "One", username: "u", password: "p&", ..Default::default() };
        let entry = vault.add_entry(group, fields);
        entry.save_history(&mut vault);
        entry.save_history(&mut vault);
        entry.set_password(&mut vault, "new");
        let two = vault
            .add_entry(root, NewEntry { title: "Two", password: "{REF:P@T:One}!", ..Default::default() });
        assert_eq!(vault.resolve(two.password(&vault).unwrap()).unwrap().as_str(), "new!");
        let id = entry.uuid(&vault).unwrap();
        let saved = vault.save().unwrap();
        let vault = Vault::open(&saved, Some("a"), Some(b"key")).unwrap();
        assert_eq!((vault.version().0, vault.kdf().unwrap()), (major, kdf));
        let entry = vault.find_entry(id).unwrap();
        assert_eq!(entry.path(&vault), [Some("Sites".to_owned()), Some("One".to_owned())]);
        let old: Vec<_> = entry.history(&vault).iter().map(|old| old.password(&vault).unwrap()).collect();
        assert_eq!(old, ["p&", "p&"]);
        assert!(
            entry.is_protected(&vault, "Password") && entry.history(&vault)[1].history(&vault).is_empty()
        );
    }
}

#[test]
fn protected_values_keep_their_order_also_inside_each_other() {
    let texts = |vault: &Vault| -> Vec<Option<String>> {
        let document = vault.doc();
        let nodes = document.descendants(document.root()).into_iter();
        let nodes = nodes.filter(|node| document.attribute(*node, "Protected").is_some());
        nodes.map(|node| document.text(node).filter(|text| !text.is_empty()).map(str::to_owned)).collect()
    };
    for major in [4, 3] {
        let mut vault =
            Vault::create(Some("a"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, major).unwrap();
        let root = vault.root_group().unwrap();
        let entry = vault.add_entry(root, NewEntry { title: "One", password: "first", ..Default::default() });
        let document = vault.doc_mut();
        let string = document.add(entry.0, "String", None);
        document.add(string, "Key", Some("odd"));
        let outer = document.add(string, "Value", Some("outer"));
        for text in [Some("inner"), None, Some("after an empty one")] {
            let inner = document.add(outer, "Value", text);
            document.set_attribute(inner, "Protected", "True");
        }
        document.set_attribute(outer, "Protected", "True");
        vault.add_entry(root, NewEntry { title: "Two", password: "last", ..Default::default() });
        let before = texts(&vault);
        assert_eq!(before.iter().flatten().count(), 5);
        let opened = Vault::open(&vault.save().unwrap(), Some("a"), None).unwrap();
        assert_eq!(texts(&opened), before);
    }
}

#[test]
fn a_save_keeps_the_hardware_key_challenge() {
    let kdf = Kdf::Argon2 { id: false, iterations: 1, memory: 1 << 16, parallelism: 1, version: 0x13 };
    let mut vault = Vault::create(Some("a"), None, Cipher::Aes256, kdf, 4).unwrap();
    let first = vault.save().unwrap();
    let challenge = akdbx_kdbx::header_challenge(&first).unwrap();
    let second = vault.save().unwrap();
    assert_eq!(akdbx_kdbx::header_challenge(&second).unwrap(), challenge);
    assert!(Vault::open(&second, Some("a"), None).is_ok());
    let mut other = Vault::create(Some("a"), None, Cipher::Aes256, kdf, 4).unwrap();
    assert_ne!(akdbx_kdbx::header_challenge(&other.save().unwrap()).unwrap(), challenge);
}

#[test]
fn references_without_an_end_or_target_give_nothing() {
    let mut vault = Vault::create(Some("a"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
    let root = vault.root_group().unwrap();
    vault.add_entry(
        root,
        NewEntry { title: "Loop", password: "{REF:P@T:Loop}{REF:P@T:Loop}", ..Default::default() },
    );
    for text in ["{REF:P@T:Loop}", "{REF:P@T:Missing}", "{REF:P@I:zz}", "{REF:I@T:Loop}"] {
        assert!(vault.resolve(text).is_none(), "{text}");
    }
    assert_eq!(vault.resolve("{REF:X@T:a} plain").unwrap().as_str(), "{REF:X@T:a} plain");
}

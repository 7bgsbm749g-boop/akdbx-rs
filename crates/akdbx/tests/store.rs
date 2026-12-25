//! The vault store on Linux and macOS, with synthetic vaults in temporary folders.
#![cfg(unix)]

use akdbx::persistence::{OpenError, SaveError, VaultStore};
use akdbx::unlock_keys::{UnlockKeys, key_material, read_challenge};
use akdbx::versions;
use akdbx_kdbx::{Cipher, Kdf, NewEntry, Vault};
use std::fs::{self, Permissions};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;
use zeroize::Zeroizing;

struct Case {
    folder: TempDir,
    path: PathBuf,
}

fn private_folder() -> TempDir {
    tempfile::Builder::new().permissions(Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn case() -> Case {
    let folder = private_folder();
    let path = folder.path().canonicalize().unwrap().join("vault.kdbx");
    let mut vault = Vault::create(Some("master"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
    let root = vault.root_group().unwrap();
    vault.add_entry(root, NewEntry { title: "One", username: "u", password: "old", ..Default::default() });
    write(&path, &vault.save().unwrap());
    Case { folder, path }
}

fn write(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn open(case: &Case) -> (VaultStore, Vault) {
    let store = VaultStore::new(&case.path).unwrap();
    let vault = store.open(Some("master"), None, None).unwrap();
    (store, vault)
}

fn change(vault: &mut Vault) -> Result<(), SaveError> {
    vault.entries()[0].set_password(vault, "new");
    Ok(())
}

fn password(case: &Case) -> String {
    let (_, vault) = open(case);
    vault.entries()[0].password(&vault).unwrap().to_owned()
}

fn names(case: &Case) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(case.folder.path())
        .unwrap()
        .map(|item| item.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn refusal<T>(result: Result<T, SaveError>) -> String {
    result.err().expect("a refusal").public().expect("a public message").to_owned()
}

#[test]
fn a_save_replaces_the_vault_and_keeps_an_encrypted_backup() {
    let case = case();
    let before = fs::read(&case.path).unwrap();
    let (store, vault) = open(&case);
    assert!(store.writable() && store.merge_writable() && store.check_write_inputs().unwrap());
    let saved = store.commit(&vault, change, |_| Ok(())).unwrap();
    assert_eq!(saved.entries()[0].password(&saved), Some("new"));
    assert_eq!(vault.entries()[0].password(&vault), Some("old"));
    assert_eq!(password(&case), "new");
    let names = names(&case);
    let backup = names.iter().find(|name| name.starts_with(".vault.kdbx.akdbx-backup-")).unwrap();
    assert_eq!(fs::read(case.folder.path().join(backup)).unwrap(), before);
    assert_eq!(names.len(), 3, "{names:?}");
    for name in &names {
        assert_eq!(fs::metadata(case.folder.path().join(name)).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // The store follows its own save.
    store.commit(&saved, change, |_| Ok(())).unwrap();
}

#[test]
fn a_vault_that_changed_on_disk_is_never_replaced() {
    let case = case();
    let (store, vault) = open(&case);
    let (other, theirs) = open(&case);
    other
        .commit(
            &theirs,
            |vault| {
                vault.entries()[0].set_password(vault, "theirs");
                Ok::<_, SaveError>(())
            },
            |_| Ok(()),
        )
        .unwrap();
    assert!(!store.writable() && store.merge_writable());
    assert_eq!(
        refusal(store.commit(&vault, change, |_| Ok(()))),
        "vault changed on disk; restart and unlock"
    );
    assert_eq!(password(&case), "theirs");
}

#[test]
fn a_change_during_the_save_or_a_refused_check_leaves_the_original() {
    let case = case();
    let before = fs::read(&case.path).unwrap();
    let (store, vault) = open(&case);
    let path = case.path.clone();
    let result = store.commit(&vault, change, |_| {
        write(&path, b"another program");
        Ok(())
    });
    assert_eq!(refusal(result), "vault changed on disk; restart and unlock");
    assert_eq!(fs::read(&case.path).unwrap(), b"another program");
    assert!(!store.recovery_required());
    write(&case.path, &before);
    let (store, vault) = open(&case);
    assert_eq!(refusal(store.commit(&vault, change, |_| Err(SaveError::refused("no")))), "no");
    assert_eq!(fs::read(&case.path).unwrap(), before);
    assert!(!names(&case).iter().any(|name| name.contains("akdbx-write")));
}

#[test]
fn unsafe_places_refuse_a_save_but_still_open() {
    let case = case();
    let (store, vault) = open(&case);
    assert_eq!(store.check_location().unwrap(), None);
    fs::set_permissions(case.folder.path(), Permissions::from_mode(0o777)).unwrap();
    assert!(!store.writable());
    assert_eq!(
        refusal(store.commit(&vault, change, |_| Ok(()))),
        "unsafe vault directory; use trusted ancestry"
    );
    assert_eq!(
        store.check_location().unwrap().unwrap(),
        "a folder above the vault can be changed by another user"
    );
    open(&case);
    fs::set_permissions(case.folder.path(), Permissions::from_mode(0o700)).unwrap();
    fs::hard_link(&case.path, case.folder.path().join("second")).unwrap();
    assert_eq!(refusal(store.commit(&vault, change, |_| Ok(()))), "unsafe vault file");
    assert_eq!(
        store.check_location().unwrap().unwrap(),
        "the vault file has another owner or a second hard link"
    );
}

#[test]
fn a_lock_or_an_unfinished_merge_blocks_a_save() {
    let case = case();
    let (store, vault) = open(&case);
    let folder = store.directory(true).unwrap();
    let lock = store.advisory_lock(folder.as_fd()).unwrap();
    assert!(!store.check_write_inputs().unwrap() && !store.recovery_required());
    assert_eq!(refusal(store.commit(&vault, change, |_| Ok(()))), "vault write busy; update not saved");
    drop(lock);
    let operation = "0123456789abcdef0123456789abcdef";
    let bundle = case.folder.path().join(format!(".vault.kdbx.akdbx-merge-{operation}"));
    let receipt = |state: &str| {
        write(
            &bundle.join("receipt.json"),
            format!("{{\"operation_id\": \"{operation}\", \"state\": \"{state}\"}}").as_bytes(),
        );
    };
    fs::create_dir(&bundle).unwrap();
    fs::set_permissions(&bundle, Permissions::from_mode(0o700)).unwrap();
    receipt("saved");
    assert!(store.check_write_inputs().unwrap());
    receipt("prepared");
    assert!(!store.check_write_inputs().unwrap() && store.recovery_required());
    assert_eq!(
        refusal(store.commit(&vault, change, |_| Ok(()))),
        "save outcome uncertain; restart and unlock"
    );
    // A restart does not forget it.
    assert!(open(&case).0.recovery_required());
    assert_eq!(password(&case), "old");
}

#[test]
fn a_merge_folder_that_is_moved_during_a_look_does_not_block_a_save() {
    let case = case();
    let (store, _) = open(&case);
    let operation = "0123456789abcdef0123456789abcdef";
    let bundle = case.folder.path().join(format!(".vault.kdbx.akdbx-merge-{operation}"));
    fs::create_dir(&bundle).unwrap();
    fs::set_permissions(&bundle, Permissions::from_mode(0o700)).unwrap();
    let receipt = format!("{{\"operation_id\": \"{operation}\", \"state\": \"saved\"}}");
    write(&bundle.join("receipt.json"), receipt.as_bytes());
    let other = case.folder.path().join("moved");
    let ended = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !ended.load(Ordering::Relaxed) {
                let _ = fs::rename(&bundle, &other);
                let _ = fs::rename(&other, &bundle);
            }
        });
        for _ in 0..5000 {
            let _ = store.check_write_inputs();
        }
        ended.store(true, Ordering::Relaxed);
    });
    assert!(!store.recovery_required() && store.check_write_inputs().unwrap());
}

#[test]
fn the_key_file_must_stay_the_same() {
    let case = case();
    let key = case.folder.path().join("key");
    write(&key, b"synthetic key");
    let (_, vault) = open(&case);
    let mut vault = {
        let mut with_key =
            Vault::create(Some("master"), Some(b"synthetic key"), Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4)
                .unwrap();
        let root = with_key.root_group().unwrap();
        with_key.add_entry(
            root,
            NewEntry {
                title: vault.entries()[0].title(&vault).unwrap(),
                password: "old",
                ..Default::default()
            },
        );
        with_key
    };
    write(&case.path, &vault.save().unwrap());
    let store = VaultStore::new(&case.path).unwrap();
    assert!(matches!(store.open(Some("master"), None, None), Err(OpenError::Credentials)));
    let vault = store.open(Some("master"), Some(&key), None).unwrap();
    let vault = store.commit(&vault, change, |_| Ok(())).unwrap();
    // The same bytes in a new file are still the same key.
    fs::remove_file(&key).unwrap();
    write(&key, b"synthetic key");
    assert!(!store.writable() && store.check_write_inputs().unwrap() && store.writable());
    write(&key, b"Synthetic key");
    assert!(!store.writable());
    assert_eq!(
        refusal(store.commit(&vault, change, |_| Ok(()))),
        "key file changed on disk; restart and unlock"
    );
    fs::remove_file(&key).unwrap();
    symlink("/dev/zero", &key).unwrap();
    assert!(store.commit(&vault, change, |_| Ok(())).is_err());
}

#[test]
fn a_snapshot_folder_stays_bound() {
    let case = case();
    let other = private_folder();
    let place = other.path().canonicalize().unwrap();
    let text = place.to_str().unwrap();
    let (store, _) = open(&case);
    let folder = store.directory(true).unwrap();
    let folder = folder.as_fd();
    assert!(store.snapshot_directory(folder, None).unwrap().is_none());
    for bad in [
        "relative",
        case.folder.path().canonicalize().unwrap().to_str().unwrap(),
        &format!("{text}/"),
        &format!("{text}/x/.."),
    ] {
        assert_eq!(
            refusal(store.snapshot_directory(folder, Some(bad))),
            "admission snapshots require an absolute external directory"
        );
    }
    fs::set_permissions(&place, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        refusal(store.snapshot_directory(folder, Some(text))),
        "admission snapshot directory must be owned and mode 0700"
    );
    fs::set_permissions(&place, Permissions::from_mode(0o700)).unwrap();
    assert!(store.snapshot_directory(folder, Some(text)).unwrap().is_some());
    assert!(store.snapshot_directory(folder, None).unwrap().is_some());
    assert_eq!(
        refusal(store.snapshot_directory(folder, Some("/other"))),
        "admission snapshot directory differs from durable binding; refused"
    );
}

#[test]
fn a_save_keeps_the_challenge_of_a_hardware_key() {
    let case = case();
    let response = Zeroizing::new(vec![7; 20]);
    let material = key_material(None, Some(&response)).unwrap().unwrap();
    let kdf = Kdf::Argon2 { id: false, iterations: 1, memory: 1 << 16, parallelism: 1, version: 0x13 };
    let mut vault = Vault::create(Some("master"), Some(&material), Cipher::Aes256, kdf, 4).unwrap();
    let root = vault.root_group().unwrap();
    vault.add_entry(root, NewEntry { title: "One", password: "old", ..Default::default() });
    write(&case.path, &vault.save().unwrap());
    let challenge = read_challenge(&case.path);
    assert!(challenge.is_some());
    let keys = UnlockKeys { challenge: challenge.clone(), responses: vec![response], ..Default::default() };
    let open = || {
        let store = VaultStore::new(&case.path).unwrap();
        let vault = store.open(Some("master"), None, Some(&keys)).unwrap();
        (store, vault)
    };
    let (store, vault) = open();
    let vault = store.commit(&vault, change, |_| Ok(())).unwrap();
    store.commit(&vault, change, |_| Ok(())).unwrap();
    assert_eq!(read_challenge(&case.path), challenge);
    let (_, vault) = open();
    assert_eq!(vault.entries()[0].password(&vault), Some("new"));
}

#[test]
fn preserved_versions_survive_saves_and_a_damaged_one_is_refused() {
    let case = case();
    let (store, vault) = open(&case);
    let ledger = versions::collect(&[&vault], true).unwrap();
    let vault = store
        .commit(&vault, |vault| Ok::<_, SaveError>(versions::ensure(vault, &ledger).map(|_| ())?), |_| Ok(()))
        .unwrap();
    assert_eq!(versions::archives(&vault, None).unwrap(), ledger);
    assert_eq!((versions::active_entries(&vault).len(), vault.entries().len()), (1, 2));
    let vault = store.commit(&vault, change, |_| Ok(())).unwrap();
    versions::verify(&vault, &ledger).unwrap();
    let archived =
        vault.entries().into_iter().find(|entry| !versions::active_entries(&vault).contains(entry)).unwrap();
    let result = store.commit(
        &vault,
        |vault| {
            archived.delete(vault);
            Ok(())
        },
        |_| Ok(()),
    );
    assert_eq!(refusal(result), "preserved version verification failed; target not replaced");
    let result = store.commit(
        &vault,
        |vault| {
            archived.set_field(vault, "akdbx.capsule-sha256", "0", None);
            Ok(())
        },
        |_| Ok(()),
    );
    assert_eq!(refusal(result), "invalid preserved version capsule; merge refused");
}

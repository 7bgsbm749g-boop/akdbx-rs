//! Copies of files, and access lists that the kernel keeps.

use super::*;
use crate::cli::isolate::stamp;
use crate::posix_acl::{self, ACCESS, DEFAULT, GROUP_OBJ, MASK, NO_ID, OTHER, USER, USER_OBJ, pack};
use std::fs::File;
use std::os::fd::AsFd;

fn put_acl(path: &Path, entries: &[PosixEntry]) -> bool {
    let set = rustix::fs::setxattr(path, ACCESS, &pack(entries), rustix::fs::XattrFlags::empty());
    if set.is_err() {
        eprintln!("this file system keeps no POSIX ACL: {set:?}");
    }
    set.is_ok()
}

fn acl(path: &Path) -> Vec<PosixEntry> {
    let mut entries = posix_acl::read(File::open(path).unwrap(), false).unwrap().unwrap_or_default();
    entries.sort();
    entries
}

/// Access that a user gave another account by hand: the mask is narrower than the group class.
fn by_hand(group: u16) -> Vec<PosixEntry> {
    let other = account_uid() + 1;
    let own = if group == 7 { 7 } else { 6 };
    vec![
        (USER_OBJ, own, NO_ID),
        (USER, 4, other),
        (GROUP_OBJ, group, NO_ID),
        (MASK, 4, NO_ID),
        (OTHER, 0, NO_ID),
    ]
}

#[test]
fn undo_puts_each_access_list_back_exactly() {
    let lab = Lab::linux();
    if !put_acl(&lab.sync, &by_hand(7)) || !put_acl(&lab.vault, &by_hand(4)) {
        return;
    }
    lab.set(|script| script.real_acls = true);
    assert_eq!((mode(&lab.sync), mode(&lab.vault)), (0o740, 0o640));
    lab.tailscale(&[]).ok();
    let grant = |perms| (USER, perms, account_uid());
    assert!(acl(&lab.sync).contains(&grant(7)) && acl(&lab.vault).contains(&grant(6)));
    let default = posix_acl::read(File::open(&lab.sync).unwrap(), true).unwrap().unwrap();
    // A new default list starts from the entries of the folder, not from the mode, which shows the mask.
    assert!(default.contains(&(GROUP_OBJ, 7, NO_ID)) && default.contains(&grant(6)));
    let fields = |entries: &[PosixEntry]| json!({"gid": own_gid(), "mode": 0o640, "acl": entries});
    assert_eq!(lab.record()["vault_before"], fields(&by_hand(4)));
    // The broker saves: a new file with only an entry for the desktop user.
    let saved = lab.sync.join(".vault.kdbx.tmp");
    write(&saved, "the broker saved this");
    let entries = [
        (USER_OBJ, 6, NO_ID),
        (USER, 6, own_uid()),
        (GROUP_OBJ, 0, NO_ID),
        (MASK, 6, NO_ID),
        (OTHER, 0, NO_ID),
    ];
    assert!(put_acl(&saved, &entries));
    std::fs::rename(&saved, &lab.vault).unwrap();
    lab.undo().ok();
    assert_eq!((acl(&lab.vault), mode(&lab.vault)), (by_hand(4), 0o640));
    assert_eq!((acl(&lab.sync), mode(&lab.sync)), (by_hand(7), 0o740));
    assert_eq!(posix_acl::read(File::open(&lab.sync).unwrap(), true).unwrap(), None);
    assert!(
        rustix::fs::getxattr(&lab.home, DEFAULT, &mut [0_u8; 64][..]).is_err() && mode(&lab.home) == 0o700
    );
    assert_eq!(read(&lab.vault), "the broker saved this");
}

#[test]
fn a_private_vault_gets_no_access_list_back() {
    let lab = Lab::linux();
    if !put_acl(&lab.vault, &by_hand(4)) {
        return;
    }
    rustix::fs::removexattr(&lab.vault, ACCESS).unwrap();
    std::fs::set_permissions(&lab.vault, std::fs::Permissions::from_mode(0o600)).unwrap();
    lab.set(|script| script.real_acls = true);
    lab.tailscale(&[]).ok();
    assert_eq!(mode(&lab.vault), 0o660);
    lab.undo().ok();
    assert_eq!((acl(&lab.vault), mode(&lab.vault)), (vec![], 0o600));
}

#[test]
fn undo_of_a_move_keeps_the_access_list_and_mode_of_the_users_file() {
    let lab = Lab::linux();
    if !put_acl(&lab.vault, &by_hand(4)) {
        return;
    }
    lab.tailscale(&["--vault-place", "move"]).ok();
    write(&lab.copy(), "the broker saved this");
    lab.undo().ok();
    assert_eq!(read(&lab.vault), "the broker saved this");
    assert_eq!((acl(&lab.vault), mode(&lab.vault)), (by_hand(4), 0o640));
}

#[test]
fn a_copy_is_complete_or_absent() {
    let lab = Lab::linux();
    // The longest name of a file.
    let name = "v".repeat(250) + ".kdbx";
    let data = vec![b'x'; 300_000];
    write(&lab.home.join(&name), &data);
    let target = lab.home.join("target");
    folder(&target, 0o700);
    let (source, open) = (File::open(lab.home.join(&name)).unwrap(), File::open(&target).unwrap());
    let owner = Owner { uid: own_uid(), gid: own_gid(), mode: 0o600 };
    let copy =
        |rights: &dyn Rights| copy_file(rights, source.as_fd(), open.as_fd(), name.as_ref(), owner, None);
    lab.set(|script| script.fail_sync = true);
    assert!(copy(&lab).is_err() && names(&open).unwrap().is_empty());
    lab.set(|script| script.fail_sync = false);
    copy(&lab).unwrap();
    assert_eq!(names(&open).unwrap(), [name.as_str()]);
    assert_eq!((std::fs::read(target.join(&name)).unwrap(), mode(&target.join(&name))), (data, 0o600));
    let sub = File::open(&lab.sync).unwrap();
    let refused = copy_file(&lab, sub.as_fd(), open.as_fd(), "x".as_ref(), owner, None);
    assert_eq!(refused.unwrap_err().text(), "x: the source is not a regular file");
}

#[test]
fn a_long_vault_name_is_cut_to_fit_when_it_is_kept_aside() {
    let name = |stem: String, stamp: &str| {
        aside_name(&Path::new("/home/alice").join(stem + ".kdbx"), stamp).into_string().unwrap()
    };
    let long = name("v".repeat(250), &stamp());
    assert!(long.len() == 255 && long.ends_with(".kdbx") && long.contains(".before-akdbx-undo-"));
    assert_eq!(name("vault".into(), "STAMP"), "vault.before-akdbx-undo-STAMP.kdbx");
    let wide = name("\u{fc}".repeat(130), "S");
    assert!(wide.len() <= 255 && wide.starts_with('\u{fc}'));
    assert_ne!(stamp(), stamp());
}

#[test]
fn values_of_the_service_manager_are_unquoted() {
    for (quoted, value) in [
        ("/home/alice/.config", "/home/alice/.config"),
        ("$'/home/a b'", "/home/a b"),
        (r"$'a\'b\\c\td'", "a'b\\c\td"),
        (r"$'\303\274\x41'", "\u{fc}A"),
        ("$''", ""),
    ] {
        assert_eq!(linux::systemd_value(quoted), value, "{quoted}");
    }
}

#[test]
fn names_that_a_unit_cannot_hold_are_refused_and_percent_signs_are_kept() {
    let lab = Lab::linux();
    let folder_path = lab.home.join("50% $HOME \"x\"");
    folder(&folder_path, 0o700);
    write(&folder_path.join("v.kdbx"), VAULT);
    let vault = show(&folder_path.join("v.kdbx"));
    lab.run(&[&TAILSCALE[..], &["--vault", &vault]].concat()).ok();
    let word = format!("\"{}/50%% $$HOME \\\"x\\\"/v.kdbx\"", lab.home.display());
    assert!(lab.exec_start().contains(&word), "{}", lab.exec_start());
}

//! What setup asks of Windows: private files, the checks of the vault path, this user, and folder junctions.

use crate::args::repr;
use crate::persistence::{SaveError, VaultStore};
use crate::relay::{os_error_name, os_error_text};
use crate::windows::handle::is_missing;
use crate::windows::{files, security};
use std::io;
use std::path::Path;
use windows::Win32::UI::Shell::IsUserAnAdmin;

/// The refusal of a vault or key file that the broker could not open.
fn vault_error(error: SaveError) -> String {
    match error {
        SaveError::Io(error) if is_missing(&error) || error.kind() == io::ErrorKind::NotFound => {
            "the vault or key file does not exist; setup never creates one".to_owned()
        }
        SaveError::Io(error) => match error.raw_os_error() {
            Some(code) => format!(
                "the broker could not open this path (Windows error {code}); use a private local NTFS folder"
            ),
            None => format!("{error}; the vault, key file and their folder must be private to you"),
        },
        error => error.to_string(),
    }
}

/// The broker's own checks of the vault path. The text says why it would refuse saves.
pub fn vault(vault: &Path, keyfile: Option<&Path>) -> Result<Option<String>, String> {
    let check = || -> Result<_, SaveError> {
        let store = VaultStore::new(vault)?;
        let problem = store.check_location()?;
        keyfile.map_or(Ok(()), |keyfile| store.check_keyfile_location(keyfile))?;
        Ok(problem)
    };
    check().map(|problem| problem.map(|problem| problem.into_owned())).map_err(vault_error)
}

/// A file that only this user and the system can read. `None` when it does not exist.
pub fn read_private(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, String> {
    files::read_private_optional(path, limit as u64)
        .map_err(|error| format!("{}: {}", os_error_name(&error), os_error_text(&error)))
}

/// Create or check a folder that only this user and the system can open.
pub fn private_folder(path: &Path) -> Result<(), String> {
    files::ensure_private_folder(path).map_err(|error| os_error_text(&error))
}

/// Write a file that only this user and the system can read.
pub fn replace_private(path: &Path, data: &[u8]) -> Result<(), String> {
    files::replace_private(path, data, true).map_err(|error| os_error_text(&error))
}

/// Whether this process has administrator rights.
pub fn elevated() -> bool {
    // SAFETY: the call has no conditions.
    unsafe { IsUserAnAdmin() }.as_bool()
}

/// This user as `DOMAIN\name`.
pub fn user() -> Option<String> {
    security::own_account().ok()
}

/// A directory junction to a folder, which needs no elevation.
pub fn link(source: &Path, target: &Path) -> Result<(), String> {
    files::create_junction(source, target).map_err(|error| {
        let [source, target] = [source, target].map(|path| repr(&path.to_string_lossy()));
        format!("{}: {source} -> {target}", os_error_text(&error))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{is_wine, private_folder as new_folder, share, write_private};

    #[test]
    fn the_vault_is_checked_without_a_read() {
        const MISSING: &str = "the vault or key file does not exist; setup never creates one";
        let (_guard, folder) = new_folder();
        let (path, key) = (folder.join("vault.kdbx"), folder.join("key"));
        write_private(&path, b"synthetic encrypted vault");
        write_private(&key, b"synthetic key");
        assert_eq!(vault(&path, Some(&key)), Ok(None));
        assert_eq!(vault(&folder.join("missing.kdbx"), None).unwrap_err(), MISSING);
        assert_eq!(vault(&folder.join("missing").join("vault.kdbx"), None).unwrap_err(), MISSING);
        assert_eq!(vault(&path, Some(&folder.join("missing"))).unwrap_err(), MISSING);

        let writable = path.metadata().unwrap().permissions();
        let mut locked = writable.clone();
        locked.set_readonly(true);
        std::fs::set_permissions(&path, locked).unwrap();
        assert_eq!(vault(&path, None), Ok(Some("the vault file is read-only".to_owned())));
        std::fs::set_permissions(&path, writable).unwrap();

        let refused = |path: &Path, keyfile| {
            let error = vault(path, keyfile).unwrap_err();
            assert!(
                error.ends_with("; the vault, key file and their folder must be private to you"),
                "{error}"
            );
        };
        std::fs::hard_link(&path, folder.join("second.kdbx")).unwrap();
        refused(&path, None);
        std::fs::remove_file(folder.join("second.kdbx")).unwrap();
        share(&key);
        refused(&path, Some(&key));
    }

    #[test]
    fn a_junction_leads_to_its_folder_and_replaces_nothing() {
        let (_guard, folder) = new_folder();
        let (source, target) = (folder.join("the skill"), folder.join("link"));
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("SKILL.md"), "skill").unwrap();
        let linked = link(&source, &target);
        if is_wine() {
            // Wine has no call that makes a junction. A failed one leaves no folder.
            assert!(linked.unwrap_err().starts_with("[Errno 50] ") && !target.exists());
            return;
        }
        linked.unwrap();
        assert_eq!(std::fs::read_to_string(target.join("SKILL.md")).unwrap(), "skill");
        assert!(target.symlink_metadata().unwrap().is_symlink());
        assert_eq!(target.read_link().unwrap(), source);
        // A vault behind a link is refused.
        write_private(&source.join("vault.kdbx"), b"synthetic encrypted vault");
        assert!(vault(&target.join("vault.kdbx"), None).is_err());
        assert!(link(&source, &target).unwrap_err().contains(" -> "));
        // This removes only the link.
        std::fs::remove_dir(&target).unwrap();
        assert!(source.join("SKILL.md").is_file());
        assert!(link(&folder.join("missing"), &target).is_err() && !target.exists());
    }

    #[test]
    fn answers_are_private_files() {
        let (_guard, folder) = new_folder();
        let folder = folder.join("akdbx");
        let path = folder.join("setup.json");
        private_folder(&folder).unwrap();
        private_folder(&folder).unwrap();
        assert_eq!(read_private(&path, 100), Ok(None));
        replace_private(&path, b"{}").unwrap();
        replace_private(&path, b"{\"a\": 1}").unwrap();
        assert_eq!(read_private(&path, 100).unwrap().unwrap(), b"{\"a\": 1}");
        let error = read_private(&path, 3).unwrap_err();
        assert!(error.ends_with(": Windows private file exceeds the input budget"), "{error}");
        share(&path);
        assert!(read_private(&path, 100).unwrap_err().starts_with("PermissionError: "));
        share(&folder);
        assert!(private_folder(&folder).is_err());
    }

    #[test]
    fn this_user_has_a_domain_and_a_name() {
        let user = user().unwrap();
        let (domain, name) = user.split_once('\\').unwrap();
        assert!(!domain.is_empty() && !name.is_empty());
        assert_eq!(
            security::account_sid(&user).unwrap(),
            crate::windows::process::own_identity().unwrap().sid
        );
    }
}

//! Helpers for the unit tests of this crate.

use std::path::PathBuf;
use tempfile::TempDir;

/// A folder that only this user can open, below trusted folders, and its real path. The path is short enough
/// for a Unix socket.
pub fn private_folder() -> (TempDir, PathBuf) {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let folder = builder.tempdir().expect("a temporary folder");
    let path = folder.path().canonicalize().expect("its path");
    (folder, path)
}

//! Private files of a command: values that must not be in its arguments, and settings.

use crate::notifications::valid_webhook_url;
use crate::text;
use std::io::{self, Write};
use std::path::Path;

/// The callback URL in an owned private file. `None` for any other file or content.
#[cfg(unix)]
pub fn read_webhook_url(path: &Path) -> Option<String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    use std::io::Read;

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = open(path, flags, Mode::empty()).ok()?;
    let info = fstat(&file).ok()?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_uid != crate::runtime::own_uid()
        || info.st_mode & 0o7777 != 0o600
        || info.st_size > 4096
    {
        return None;
    }
    let mut content = String::new();
    std::fs::File::from(file).take(4097).read_to_string(&mut content).ok()?;
    let url = text::strip(&content);
    valid_webhook_url(url).then(|| url.to_owned())
}

/// The callback URL in a private file. `None` for any other file or content.
#[cfg(windows)]
pub fn read_webhook_url(path: &Path) -> Option<String> {
    let (data, _) = crate::windows::files::read_private(path, 4096).ok()?;
    let content = String::from_utf8(data).ok()?;
    let url = text::strip(&content);
    valid_webhook_url(url).then(|| url.to_owned())
}

/// Make a folder that only this user can open, when it does not exist.
pub fn make_folder(folder: &Path) -> io::Result<()> {
    if folder.is_dir() {
        return Ok(());
    }
    if let Some(above) = folder.parent() {
        std::fs::create_dir_all(above)?;
    }
    #[cfg(unix)]
    return std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(folder);
    #[cfg(not(unix))]
    std::fs::create_dir(folder)
}

/// Replace a file with one of this mode, through a new file beside it. A new folder is only for this user.
pub fn write_private(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let folder = path.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
    make_folder(folder)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.{}", crate::random::hex(4)));
    let result = write_new(&temporary, data, mode).and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Write a file that does not exist yet.
pub fn write_new(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let mut options = std::fs::File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    let mut file = options.open(path)?;
    // The umask can take bits away from the mode of a new file.
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    file.write_all(data)?;
    file.sync_all()
}

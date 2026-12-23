//! Files that hold a private value for a command, so that the value is not in its arguments.

use crate::notifications::valid_webhook_url;
use crate::text;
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

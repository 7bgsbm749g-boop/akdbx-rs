//! The programs of a release: read from its wheel, which is a file or the checked download.
//!
//! The wheel holds complete programs, so nothing of it runs during the installation.

use super::{Fault, Result, refused};
use crate::VERSION;
use crate::versions::sha256_hex;
use crate::zip::Archive;
use std::time::Duration;

/// The names of the programs, without the `.exe` of Windows.
pub const PROGRAMS: [&str; 3] = ["akdbx", "akdbx-browser-import", "akdbx-extension-host"];
pub const WHEEL_LIMIT: usize = 64 * 1024 * 1024;
const SUMS_LIMIT: usize = 64 * 1024;
const PROGRAM_LIMIT: u64 = 256 * 1024 * 1024;
const RELEASES: &str = "https://github.com/7bgsbm749g-boop/akdbx-rs/releases/download";
const TIMEOUT: Duration = Duration::from_secs(60);
const REDIRECTS: usize = 10;

/// Download at most the given number of bytes.
pub type Fetch<'a> = dyn Fn(&str, usize) -> Result<Vec<u8>> + 'a;

/// The system whose programs a wheel holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Macos,
    Windows,
}

impl Platform {
    /// The file name of a program.
    pub fn file_name(self, program: &str) -> String {
        if self == Platform::Windows { format!("{program}.exe") } else { program.to_owned() }
    }
}

/// The programs of a wheel, in the order of [`PROGRAMS`].
pub struct Wheel {
    pub version: String,
    pub programs: Vec<Vec<u8>>,
}

/// The platform of this computer in the name of a release wheel.
pub fn platform_tag(platform: Platform) -> String {
    match (platform, std::env::consts::ARCH) {
        (Platform::Linux, arch) => format!("manylinux_2_17_{arch}"),
        (Platform::Macos, "aarch64") => "macosx_11_0_arm64".to_owned(),
        (Platform::Macos, arch) => format!("macosx_11_0_{arch}"),
        (Platform::Windows, "aarch64") => "win_arm64".to_owned(),
        (Platform::Windows, _) => "win_amd64".to_owned(),
    }
}

/// Whether the programs of a wheel with this file name run on this computer.
fn is_for_this_platform(name: &str, platform: Platform) -> bool {
    let own = platform_tag(platform);
    let tags = name.strip_suffix(".whl").and_then(|name| name.rsplit('-').next()).unwrap_or_default();
    // A wheel that was built on this computer names only the system.
    tags.split('.').any(|tag| match platform {
        Platform::Linux => {
            (tag.starts_with("linux_") || tag.starts_with("manylinux"))
                && tag.ends_with(&own["manylinux_2_17".len()..])
        }
        Platform::Macos => {
            tag.starts_with("macosx_")
                && (tag.ends_with(&own["macosx_11_0".len()..]) || tag.ends_with("_universal2"))
        }
        Platform::Windows => tag == own,
    })
}

/// Read a wheel completely. An error says what is wrong with it.
pub fn read(name: &str, data: &[u8], platform: Platform) -> std::result::Result<Wheel, String> {
    if !is_for_this_platform(name, platform) {
        return Err(format!(
            "its name is not that of an akdbx wheel for this computer (akdbx-VERSION-py3-none-{}.whl)",
            platform_tag(platform)
        ));
    }
    let archive = Archive::open(data).ok_or("it is not a valid wheel")?;
    let only = |wanted: &dyn Fn(&str) -> bool| {
        let mut found = archive.entries.iter().filter(|entry| wanted(&entry.name));
        found.next().filter(|_| found.next().is_none())
    };
    let metadata = |name: &str| {
        let folder = name.strip_suffix(".dist-info/METADATA").and_then(|name| name.strip_prefix("akdbx-"));
        folder.is_some_and(|version| !version.is_empty() && !version.contains('/'))
    };
    let text =
        only(&metadata).filter(|entry| entry.size <= PROGRAM_LIMIT).and_then(|entry| archive.read(entry));
    let text = text.ok_or("it has no single METADATA file of akdbx")?;
    let text = String::from_utf8_lossy(&text[..text.len().min(65536)]);
    let version = text.lines().find_map(|line| line.strip_prefix("Version:")?.split_whitespace().next());
    let version = version.ok_or("its METADATA names no version")?.to_owned();
    let program = |name: &&str| {
        let path = format!("akdbx-{version}.data/scripts/{}", platform.file_name(name));
        let entry = only(&|name| name == path).filter(|entry| (1..=PROGRAM_LIMIT).contains(&entry.size));
        entry.and_then(|entry| archive.read(entry)).ok_or_else(|| format!("it has no usable program {path}"))
    };
    let programs = PROGRAMS.iter().map(program).collect::<std::result::Result<_, _>>()?;
    Ok(Wheel { version, programs })
}

/// The release wheel of this version, checked against the SHA256SUMS of the release.
pub fn release(fetch: &Fetch<'_>, platform: Platform) -> Result<Wheel> {
    let name = format!("akdbx-{VERSION}-py3-none-{}.whl", platform_tag(platform));
    let sums = fetch(&format!("{RELEASES}/v{VERSION}/SHA256SUMS"), SUMS_LIMIT)?;
    let sums =
        String::from_utf8(sums).map_err(|error| Fault::other("UnicodeDecodeError", error.to_string()))?;
    let expected = sums.lines().find_map(|line| match line.split_whitespace().collect::<Vec<_>>()[..] {
        [sum, file] if file.trim_start_matches('*') == name => Some(sum),
        _ => None,
    });
    let is_sum = |sum: &&str| sum.len() == 64 && sum.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let Some(expected) = expected.filter(is_sum) else {
        return refused(format!("the release SHA256SUMS of {VERSION} names no {name}"));
    };
    let data = fetch(&format!("{RELEASES}/v{VERSION}/{name}"), WHEEL_LIMIT)?;
    if sha256_hex(&data) != expected {
        return refused(format!(
            "the downloaded {name} does not match the release SHA256SUMS; nothing was installed"
        ));
    }
    let wheel = read(&name, &data, platform);
    wheel.or_else(|problem| refused(format!("the downloaded {name} cannot be installed: {problem}")))
}

/// Download a file over HTTPS. A redirect can lead to another host, but never to a plain connection.
pub fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    let failed = |problem: String| Fault::other("URLError", format!("cannot download {url}: {problem}"));
    let mut address = url.to_owned();
    for _ in 0..=REDIRECTS {
        let answer = crate::firefox_signing::get(&address, TIMEOUT, limit);
        let answer = answer.ok_or_else(|| failed("no complete answer".to_owned()))?;
        match (answer.status, answer.location) {
            (200, _) => return Ok(answer.body),
            (301 | 302 | 303 | 307 | 308, Some(location)) if location.starts_with("https://") => {
                address = location;
            }
            (status, _) => return Err(failed(format!("HTTP status {status}"))),
        }
    }
    Err(failed("too many redirects".to_owned()))
}

/// A wheel that the administrator named. `shown` is its path and `name` its file name.
pub fn named(shown: &str, name: &str, data: &[u8], platform: Platform) -> Result<Wheel> {
    if data.len() > WHEEL_LIMIT {
        return refused(format!("{shown} is larger than expected"));
    }
    read(name, data, platform).or_else(|problem| refused(format!("{shown} cannot be installed: {problem}")))
}

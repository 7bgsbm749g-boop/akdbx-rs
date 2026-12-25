//! The files of the fill extension, its version and its archives.
//!
//! The build has no broker address and no build ID, so every akdbx with this extension version writes the same files
//! for every user, and a release attaches them. The popup asks the user to confirm the broker's address on first use
//! and then binds the broker's key through the HTTPS page of that address (`trust.js`).

use crate::extension_route::versions::EXTENSION_VERSION;
use crate::extension_route::{FIREFOX_EXTENSION_ID, HOST_NAME};
use crate::json::{self, Object, Value, json};
use crate::{
    browser_code, browser_identity, browser_password, card_processor, field_rules, password_frames, zip,
};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::LazyLock;

/// The public key that gives every unpacked copy the same extension ID.
pub const EXTENSION_KEY: &str = concat!(
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxc7bzfI9oXFOvC2UNIVQYcoX5EZ++4YevmQbMTCKPJYgDb91uJ80Z3Kd",
    "AOlAyV2inpkrCPI2LMaJuhex3+cep32fMlPDdVyMf/Q/bp0jND91nrxT1C3ZHiM52GrKBDWnjR+E8gQ1q/nQM+7g22VY53oPfae",
    "hsdiTXfZxHcsz4SUkdA4efd/CZX2XXofRB1mYxKjmtm2RUG5uBFp5OHmjoj3mhLEwR8pOxyN99gxkRcsaOTCQ45HQXzjXJs124yA",
    "GzXx8B9Fuebbl4bXS9E7pNc0rmz5Mriq5BciZcI/UamdIVqyTSGHSPwa+PZAC2OUd1Iv7qG7YEpnqxBbBi8GQtQIDAQAB",
);
const MANIFEST: &str = "manifest.json";
const CONFIG: &str = "config.js";
const CONTENT_SCRIPT: &str = "content.js";

macro_rules! assets {
    ($folder:literal: $($name:literal),* $(,)?) => {
        [$(($name, include_bytes!(concat!("../../assets/", $folder, "/", $name)).as_slice())),*]
    };
}

/// The extension as it is written. The marks in the content script are not filled in.
pub const FILES: [(&str, &[u8]); 22] = assets!["fill_extension":
    "api.js",
    "background.js",
    "content.js",
    "early.js",
    "hardware.html",
    "hardware.js",
    "icon-128.png",
    "icon-16.png",
    "icon-32.png",
    "icon-48.png",
    "manifest.json",
    "passkey.html",
    "passkey.js",
    "popup.css",
    "popup.html",
    "popup.js",
    "trust.js",
    "webauthn-auto-page.js",
    "webauthn-auto-relay.js",
    "webauthn-page.js",
    "webauthn.js",
    "wordmark.png",
];
/// The QR decoder for read pins, unmodified, with its licence.
pub const DECODER: [(&str, &[u8]); 2] = assets!["import_assets": "jsQR.js", "jsQR.LICENSE"];

/// The files of the settings page that extensions before 0.16 had. A copy that stayed in an updated folder would
/// still open at its address, with a switch that does nothing, so a build removes it.
const RETIRED_FILES: [&str; 3] = ["options.html", "options.js", "options.css"];

/// The files of one build: the name and the content.
pub type Files = BTreeMap<String, Cow<'static, [u8]>>;

/// The name of a mark in the content script, and what a build puts in its place: the checks of the page that the
/// broker's other route runs too.
pub fn content_parts() -> [(&'static str, Cow<'static, str>); 17] {
    let selector = Value::from(browser_password::READ_SELECTOR.as_str());
    [
        ("PASSWORD_CAPTURE", browser_password::CAPTURE.as_str().into()),
        ("TOTP_FIELD", browser_password::TOTP_FIELD.into()),
        ("PASSWORD_FILL", browser_password::FILL.into()),
        ("CARD_PIN_SCRIPT", card_processor::PIN_SCRIPT.as_str().into()),
        ("FIELD_RULES", field_rules::FIELD_RULES.as_str().into()),
        ("DIAGNOSE", field_rules::DIAGNOSE.as_str().into()),
        ("CODE_PIN_SCRIPT", browser_code::CODE_PIN_SCRIPT.as_str().into()),
        ("POPUP_IDENTITY_PIN", browser_identity::POPUP_PIN_SCRIPT.as_str().into()),
        ("DIGIT_PIN_SCRIPT", browser_identity::DIGIT_PIN_SCRIPT.as_str().into()),
        ("CARD_GUARD", card_processor::GUARD.as_str().into()),
        ("PASSWORD_COUNT", password_frames::FIELD_COUNT.into()),
        ("READ_CAPTURE", browser_password::READ_CAPTURE.into()),
        ("QR_CAPTURE", browser_password::QR_CAPTURE.into()),
        ("READ", browser_password::READ.into()),
        ("OWNER_GUARD", password_frames::OWNER_GUARD.into()),
        ("READ_SELECTOR", json::spaced(&selector).into()),
        ("MAX_READ_SELECTOR", browser_password::MAX_READ_SELECTOR.to_string().into()),
    ]
}

fn content_script(template: &str) -> String {
    content_parts().iter().fold(template.to_owned(), |text, (name, part)| {
        let mark = format!("__{name}__");
        assert_eq!(text.matches(&mark).count(), 1, "the content script has the mark {mark} once");
        text.replace(&mark, part)
    })
}

fn manifest(files: &Files) -> Object {
    serde_json::from_slice(&files[MANIFEST]).expect("the packaged manifest is a JSON object")
}

fn manifest_text(manifest: Object) -> Vec<u8> {
    json::indented(&Value::Object(manifest), 2).into_bytes()
}

/// The files of the build without `config.js`, and with the version of the source.
fn source_files() -> Files {
    let mut files: Files =
        FILES.iter().chain(&DECODER).map(|(name, data)| ((*name).to_owned(), (*data).into())).collect();
    let template = std::str::from_utf8(&files[CONTENT_SCRIPT]).expect("the packaged script is UTF-8 text");
    let script = content_script(template);
    files.insert(CONTENT_SCRIPT.to_owned(), script.into_bytes().into());
    let mut manifest = manifest(&files);
    manifest.insert("key".to_owned(), EXTENSION_KEY.into());
    files.insert(MANIFEST.to_owned(), manifest_text(manifest).into());
    files
}

/// The version that a build writes: the one of the source, and a fourth part from the contents.
///
/// Chrome keeps the service worker of an extension until the version in the manifest changes or the extension
/// reloads; a restart of the browser alone does not replace it. With one version for two builds of other contents,
/// an old worker would run beside new content scripts. The fourth part is the first 16 bits of the hash over the
/// files, with the same line ends on every system. The broker compares it with the version that a worker reports.
static BUILT_VERSION: LazyLock<String> = LazyLock::new(|| {
    let mut contents = Sha256::new();
    for (name, data) in source_files() {
        contents.update(name);
        contents.update([0]);
        contents.update(digest_with_unix_line_ends(&data));
    }
    let digest = contents.finalize();
    format!("{}.{}", *EXTENSION_VERSION, u16::from_be_bytes([digest[0], digest[1]]))
});

/// The version that an extension built by this program reports.
pub fn built_version() -> &'static str {
    &BUILT_VERSION
}

fn digest_with_unix_line_ends(data: &[u8]) -> impl AsRef<[u8]> {
    let mut digest = Sha256::new();
    let mut start = 0;
    for end in memchr::memmem::find_iter(data, b"\r\n") {
        digest.update(&data[start..end]);
        start = end + 1;
    }
    digest.update(&data[start..]);
    digest.finalize()
}

/// The manifest of one format with the version of the build.
fn manifest_for(browser: &str, files: &Files) -> Vec<u8> {
    let mut manifest = manifest(files);
    manifest.insert("version".to_owned(), built_version().into());
    if browser == "firefox" {
        manifest.shift_remove("key");
        manifest.shift_remove("minimum_chrome_version");
        manifest.insert(
            "browser_specific_settings".to_owned(),
            json!({"gecko": {"id": FIREFOX_EXTENSION_ID, "strict_min_version": "153.0",
                             "data_collection_permissions": {"required": ["none"]}}}),
        );
        manifest.insert(
            "background".to_owned(),
            json!({"scripts": ["api.js", "config.js", "trust.js", "webauthn.js", "webauthn-page.js",
                               "background.js"]}),
        );
        // The ID that the browser itself gives each document is required, also for child frames.
        if let Some(Value::Array(permissions)) = manifest.get_mut("permissions") {
            permissions.retain(|permission| permission != "contextMenus");
            permissions.push("menus".into());
        }
    }
    manifest_text(manifest)
}

/// The worker imports this file, so Chrome caches it with the worker. The worker reports this copy of the version
/// and not the one in the manifest on the disk.
pub fn config_text(version: &str) -> String {
    format!(
        "\"use strict\";\n\
         // Written by `akdbx extension build`. Every akdbx with this extension version writes the same\n\
         // file for every user: no broker address and no build ID. The popup asks the user to confirm the\n\
         // broker address on first use (trust.js).\n\
         // The manifest version of this build. The worker reports this copy, which Chrome caches with it.\n\
         globalThis.AKDBX_EXTENSION_VERSION = {};\n",
        json::spaced(&version.into())
    )
}

/// Every file of the build in the format of a browser: the one for Firefox, or the one for all others.
pub fn build_files(browser: &str) -> Files {
    let mut files = source_files();
    let manifest = manifest_for(browser, &files);
    files.insert(MANIFEST.to_owned(), manifest.into());
    files.insert(CONFIG.to_owned(), config_text(built_version()).into_bytes().into());
    files
}

/// The same build for a native host with another name, so that a test never meets an installed one. Its version
/// stays the one of the shipped contents.
pub fn build_files_for_test_host(browser: &str, host_name: &str) -> Files {
    let mut files = build_files(browser);
    if let Some(worker) = files.get_mut("background.js") {
        *worker = String::from_utf8_lossy(worker).replace(HOST_NAME, host_name).into_bytes().into();
    }
    files
}

/// Whether the folder holds this extension in the same format.
fn holds_extension(folder: &Path, browser: &str) -> bool {
    let manifest: Value = fs::read(folder.join(MANIFEST))
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default();
    if browser == "firefox" {
        manifest["browser_specific_settings"]["gecko"]["id"] == FIREFOX_EXTENSION_ID
    } else {
        manifest["key"] == EXTENSION_KEY
    }
}

/// Write the unpacked extension. A folder that exists must hold this extension already; the extension in it keeps
/// the trust in the broker that it saved.
pub fn build(folder: &Path, browser: &str) -> io::Result<()> {
    if folder.exists() && !holds_extension(folder, browser) {
        let message = "destination exists and does not hold the akdbx extension; choose a new folder";
        return Err(io::Error::other(message));
    }
    fs::create_dir_all(folder)?;
    for name in RETIRED_FILES {
        match fs::remove_file(folder.join(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    for (name, data) in build_files(browser) {
        fs::write(folder.join(name), data)?;
    }
    Ok(())
}

/// Whether the folder holds exactly the build of this program.
pub fn is_built(folder: &Path, browser: &str) -> bool {
    build_files(browser)
        .iter()
        .all(|(name, data)| fs::read(folder.join(name)).is_ok_and(|found| found == *data))
}

/// The build as one file, which a release attaches and Mozilla signs. Its bytes depend only on the files: nothing in
/// it is compressed, because other libraries compress the same data in other ways.
pub fn archive(files: &Files) -> io::Result<Vec<u8>> {
    zip::stored(files.iter().map(|(name, data)| (name.as_str(), &**data)))
}

/// The name of the release file with the build for a browser. Only the one for Firefox is signed.
pub fn archive_name(browser: &str, signed: bool) -> String {
    let kind = if browser == "firefox" { "firefox" } else { "chrome" };
    let ending = if signed { "xpi" } else { "zip" };
    format!("akdbx-extension-{kind}-{}.{ending}", built_version())
}

/// Write the archive of the build and return it. A file that exists is never replaced: the same archive stays, and
/// any other content is the error `AlreadyExists`.
pub fn pack(output: &Path, browser: &str) -> io::Result<Vec<u8>> {
    let data = archive(&build_files(browser))?;
    match fs::File::create_new(output) {
        Ok(mut file) => file.write_all(&data)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut found = Vec::new();
            fs::File::open(output)?.take(data.len() as u64 + 1).read_to_end(&mut found)?;
            if found != data {
                return Err(error);
            }
        }
        Err(error) => return Err(error),
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_route::versions::valid_extension_version;
    use crate::testing::private_folder;

    fn manifest_of(folder: &Path) -> Value {
        serde_json::from_slice(&fs::read(folder.join(MANIFEST)).unwrap()).unwrap()
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .unwrap()
            .map(|item| item.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn every_asset_is_in_the_build() {
        let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fill_extension");
        assert_eq!(names(&assets), FILES.map(|(name, _)| name));
        let build = build_files("chrome");
        assert_eq!(build.len(), FILES.len() + DECODER.len() + 1);
        // Everything but the content script and the manifest is unchanged.
        for (name, data) in FILES.iter().chain(&DECODER) {
            assert_eq!(build[*name] == *data, ![CONTENT_SCRIPT, MANIFEST].contains(name), "{name}");
        }
    }

    #[test]
    fn the_content_script_has_the_checks_of_the_other_route() {
        let build = build_files("chrome");
        let script = std::str::from_utf8(&build[CONTENT_SCRIPT]).unwrap();
        for (name, part) in content_parts() {
            assert!(script.contains(&*part) && !script.contains(&format!("__{name}__")), "{name}");
        }
        assert_eq!(build, build_files("edge"));
    }

    #[test]
    fn the_version_comes_from_the_contents() {
        assert!(valid_extension_version(built_version()));
        assert!(built_version().starts_with(&format!("{}.", *EXTENSION_VERSION)));
        for browser in ["chrome", "firefox"] {
            let build = build_files(browser);
            assert_eq!(manifest(&build)["version"], built_version());
            assert!(build[CONFIG].ends_with(
                format!("globalThis.AKDBX_EXTENSION_VERSION = \"{}\";\n", built_version()).as_bytes()
            ));
        }
        for (text, unix) in [(&b"a\r\nb\rc\n\r\r\n"[..], &b"a\nb\rc\n\r\n"[..]), (b"\r", b"\r"), (b"", b"")] {
            assert_eq!(digest_with_unix_line_ends(text).as_ref(), Sha256::digest(unix).as_slice());
        }
    }

    #[test]
    fn the_build_for_firefox_has_an_event_page_and_the_fixed_id() {
        let (_keep, folder) = private_folder();
        let (firefox, chrome) = (folder.join("firefox"), folder.join("chrome"));
        build(&firefox, "firefox").unwrap();
        let manifest = manifest_of(&firefox);
        let gecko = &manifest["browser_specific_settings"]["gecko"];
        assert_eq!(
            (&gecko["id"], &gecko["strict_min_version"]),
            (&FIREFOX_EXTENSION_ID.into(), &"153.0".into())
        );
        assert!(manifest.get("key").is_none() && manifest.get("minimum_chrome_version").is_none());
        for script in manifest["background"]["scripts"].as_array().unwrap() {
            assert!(firefox.join(script.as_str().unwrap()).is_file(), "{script}");
        }
        let permissions = manifest["permissions"].as_array().unwrap();
        for permission in ["nativeMessaging", "scripting", "menus"] {
            assert!(permissions.contains(&permission.into()), "{permission}");
        }
        assert!(!permissions.contains(&"contextMenus".into()));
        // A new build keeps the format, and never replaces the one of another browser.
        build(&firefox, "firefox").unwrap();
        build(&chrome, "brave").unwrap();
        for (folder, browser) in [(&firefox, "chrome"), (&chrome, "firefox")] {
            assert!(build(folder, browser).unwrap_err().to_string().contains("does not hold"));
        }
        assert!(is_built(&chrome, "helium") && !is_built(&chrome, "firefox"));
    }

    #[test]
    fn a_new_build_removes_only_the_retired_files() {
        let (_keep, folder) = private_folder();
        let folder = folder.join("extension");
        build(&folder, "chrome").unwrap();
        let before = names(&folder);
        for name in RETIRED_FILES.iter().chain(&["notes.txt"]) {
            fs::write(folder.join(name), "old").unwrap();
        }
        fs::write(folder.join("popup.js"), "changed").unwrap();
        assert!(!is_built(&folder, "chrome"));
        build(&folder, "chrome").unwrap();
        fs::remove_file(folder.join("notes.txt")).unwrap();
        assert_eq!(names(&folder), before);
        assert!(is_built(&folder, "chrome"));
        let other = folder.with_file_name("other");
        fs::create_dir(&other).unwrap();
        assert!(build(&other, "chrome").is_err() && names(&other).is_empty());
    }

    #[test]
    fn a_build_for_a_test_host_keeps_the_version() {
        let (own, test) = (build_files("chrome"), build_files_for_test_host("chrome", "org.akdbx.test"));
        for (name, data) in &own {
            assert_eq!(*data == test[name], name != "background.js", "{name}");
        }
        assert!(!String::from_utf8_lossy(&test["background.js"]).contains(HOST_NAME));
    }

    #[test]
    fn an_archive_has_the_build_and_never_replaces_another_file() {
        let (_keep, folder) = private_folder();
        let output = folder.join("extension.zip");
        let data = pack(&output, "chrome").unwrap();
        assert_eq!(fs::read(&output).unwrap(), data);
        let archive = zip::Archive::open(&data).unwrap();
        let found: Files = archive
            .entries
            .iter()
            .map(|entry| (entry.name.clone(), archive.read(entry).unwrap().into()))
            .collect();
        assert_eq!(found, build_files("chrome"));
        assert_eq!(pack(&output, "edge").unwrap(), data);
        for other in [&b"other"[..], &[&data[..], b"more"].concat()] {
            fs::write(&output, other).unwrap();
            assert_eq!(pack(&output, "chrome").unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&output).unwrap(), other);
        }
        let version = built_version();
        assert_eq!(archive_name("brave", false), format!("akdbx-extension-chrome-{version}.zip"));
        assert_eq!(archive_name("firefox", true), format!("akdbx-extension-firefox-{version}.xpi"));
    }
}

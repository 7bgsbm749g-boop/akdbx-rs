//! The broker's identity key and its signed origin statements for the browser extension.
//!
//! The extension popup opens pairing and unlock links only on one trusted origin, so a replaced native host
//! cannot send the user to a look-alike page for the master password. The origin can change, so each broker has a
//! persistent ECDSA P-256 key. At each start it signs a statement with its current origin and a sequence number
//! that increases with every change. The extension learns the public key at its first pairing, from the broker's
//! HTTPS page on its trusted origin, and later accepts a new origin only in a statement of this key with a higher
//! number. A replaced native host can relay these statements, but cannot make a new one.
//!
//! The signed bytes are the JSON text of the statement with sorted keys and no whitespace. Every string is
//! printable ASCII without `"` or `\`, and each number is an integer of at most 2^53 - 1, so every JSON writer
//! gives the same bytes. The signature is `r || s`, each 32 bytes, in Base64url without padding. `key_id` is the
//! SHA-256 of the 65-byte uncompressed public point in the same form.

pub use crate::relay::FolderError as IdentityError;

use crate::json::{self, Object, Value, json};
use crate::relay::{PrivateFolder, equals, key_from_pem, key_to_pem, new_key, state_directory, take_text};
use crate::site_url::https_origin;
use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use p256::SecretKey;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const STATEMENT_TYPE: &str = "akdbx-origin";
const CHANNEL_TYPE: &str = "akdbx-channel";
const HARDWARE_TYPE: &str = "akdbx-hardware";
const VERSION: u64 = 1;
pub const MAX_SEQ: u64 = (1 << 53) - 1;
const MAX_FILE: usize = 16 * 1024;
const DIRECTORY_NAME: &str = "broker-identity";
/// The identity file of the default broker on Windows.
const DEFAULT_PIPE_NAME: &str = "identity-default.json";

const INVALID_STATEMENT: &str = "invalid origin statement";

fn refused(message: impl Into<String>) -> IdentityError {
    IdentityError::Refused(message.into())
}

fn is_base64url(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Decode text whose last character can hold bits that belong to no byte. They are ignored.
fn unbase64url(text: &str) -> Option<Vec<u8>> {
    const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone);
    GeneralPurpose::new(&URL_SAFE, LENIENT).decode(text).ok()
}

/// The form of a host in a statement: labels of lower-case letters, digits and hyphens, or an IPv6 address.
fn is_statement_host(host: &str) -> bool {
    if let Some(address) = host.strip_prefix('[') {
        return address.strip_suffix(']').is_some_and(|address| {
            (2..=45).contains(&address.len())
                && address.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'))
        });
    }
    host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// The browser's form of the HTTPS origin of `value`: lower-case host, no default port, no path.
///
/// A caller that needs an exact origin compares the result with its input.
pub fn canonical_origin(value: &str) -> Result<String, IdentityError> {
    let invalid = || refused("the origin must be an HTTPS origin");
    if !value.starts_with("https://") || value.chars().count() > 300 {
        return Err(invalid());
    }
    let origin =
        https_origin(&format!("{}/", value.trim_end_matches('/'))).map_err(|_| invalid())?.to_string();
    let authority = origin.trim_start_matches("https://");
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            // A port is at most 65535 here, so only 0 is left to refuse.
            if port == "0" { "" } else { host }
        }
        _ => authority,
    };
    if is_statement_host(host) {
        Ok(origin)
    } else {
        Err(refused("the origin must be an HTTPS origin without path, query or credentials"))
    }
}

/// The exact bytes that are signed.
pub fn canonical_bytes(statement: &Value) -> Vec<u8> {
    json::compact_sorted(statement).into_bytes()
}

/// The name of a public key, from its 65-byte uncompressed point.
pub fn key_id(point: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(point))
}

/// One broker identity at one origin, with the signed statement that the extension receives.
pub struct Identity {
    key: SecretKey,
    pub origin: String,
    pub seq: u64,
    /// The origin is another one than at the last start, or the key is new.
    pub changed: bool,
    pub public_key: String,
    pub key_id: String,
    statement: Value,
    signature: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("origin", &self.origin)
            .field("seq", &self.seq)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

fn sign(key: &SecretKey, statement: &Value) -> String {
    let signature: Signature = SigningKey::from(key).sign(&canonical_bytes(statement));
    URL_SAFE_NO_PAD.encode(signature.to_bytes())
}

impl Identity {
    pub fn new(key: SecretKey, origin: &str, seq: u64, changed: bool) -> Result<Self, IdentityError> {
        if !(1..=MAX_SEQ).contains(&seq) {
            return Err(refused("the origin sequence number is out of range"));
        }
        let origin = canonical_origin(origin)?;
        let point = key.public_key().to_sec1_bytes();
        let key_id = key_id(&point);
        let statement =
            json!({"type": STATEMENT_TYPE, "v": VERSION, "origin": origin, "seq": seq, "key_id": key_id});
        let signature = sign(&key, &statement);
        Ok(Identity {
            key,
            origin,
            seq,
            changed,
            public_key: URL_SAFE_NO_PAD.encode(point),
            key_id,
            statement,
            signature,
        })
    }

    /// Sign one extension connection: the points of the broker's key for this connection and of the extension's.
    ///
    /// The native host relays the broker's key, so it could offer its own. The extension seals a captured secret
    /// only to a key that this signature covers.
    pub fn sign_channel(&self, broker_key: &[u8], extension_key: &[u8]) -> String {
        let (broker, extension) = (URL_SAFE_NO_PAD.encode(broker_key), URL_SAFE_NO_PAD.encode(extension_key));
        let statement = json!({"type": CHANNEL_TYPE, "v": VERSION, "key_id": self.key_id,
                               "broker_key": broker, "extension_key": extension});
        sign(&self.key, &statement)
    }

    /// Sign the hardware key request of one unlock page. `now` is in seconds since 1970.
    ///
    /// The extension releases a key's response to the origin of another broker only with a fresh signature of an
    /// identity that the user allowed. A copy of the public origin statement proves nothing.
    pub fn sign_hardware(&self, challenge_hex: &str, now: f64) -> Value {
        let statement = json!({"type": HARDWARE_TYPE, "v": VERSION, "origin": self.origin, "key_id": self.key_id,
                               "challenge": challenge_hex, "issued": now as i64});
        let signature = sign(&self.key, &statement);
        json!({"statement": statement, "signature": signature})
    }

    /// The message that the extension and the identity page get.
    pub fn message(&self) -> Value {
        json!({"public_key": self.public_key, "statement": self.statement, "signature": self.signature})
    }

    /// Non-secret facts for a status answer.
    pub fn summary(&self) -> Value {
        json!({"key_id": self.key_id, "origin": self.origin, "seq": self.seq})
    }
}

/// The parts of a message with the right form. The origin and the signature are not checked yet.
fn message_parts(message: &Value) -> Option<(&Value, &str, &str, &str)> {
    let has_only = |object: &Object, keys: &[&str]| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    };
    let message = message.as_object()?;
    let statement = message.get("statement")?;
    let fields = statement.as_object()?;
    let (public_key, signature) = (message.get("public_key")?.as_str()?, message.get("signature")?.as_str()?);
    let id = fields.get("key_id")?.as_str()?;
    let valid = has_only(message, &["public_key", "statement", "signature"])
        && has_only(fields, &["type", "v", "origin", "seq", "key_id"])
        && fields.get("type")? == STATEMENT_TYPE
        && fields.get("v")?.as_u64()? == VERSION
        && (1..=MAX_SEQ).contains(&fields.get("seq")?.as_u64()?)
        && is_base64url(id, 43)
        && is_base64url(public_key, 87)
        && is_base64url(signature, 86);
    valid.then_some((statement, id, public_key, signature))
}

/// The statement of a valid identity message.
///
/// The signature must be that of `public_key` (Base64url of the point) when it is given, else of the message's
/// own key.
pub fn verify_message(message: &Value, public_key: Option<&str>) -> Result<Value, IdentityError> {
    let invalid = || refused(INVALID_STATEMENT);
    let (statement, id, key, signature) = message_parts(message).ok_or_else(invalid)?;
    // Another value than a text has no HTTPS origin either.
    let origin = statement["origin"].as_str().unwrap_or_default();
    if canonical_origin(origin)? != origin {
        return Err(invalid());
    }
    if public_key.is_some_and(|wanted| wanted != key) {
        return Err(refused("the origin statement is signed by another key"));
    }
    let point = unbase64url(key).ok_or_else(invalid)?;
    if key_id(&point) != id {
        return Err(refused("the origin statement names another key"));
    }
    let signed = || {
        let key = VerifyingKey::from_sec1_bytes(&point).ok()?;
        let signature = Signature::from_slice(&unbase64url(signature)?).ok()?;
        key.verify(&canonical_bytes(statement), &signature).ok()
    };
    signed().ok_or_else(invalid)?;
    Ok(statement.clone())
}

/// The folder of the identity files, or `None` when the environment does not name it.
pub fn default_directory() -> Option<PathBuf> {
    state_directory(DIRECTORY_NAME)
}

fn name_of(endpoint: &[u8]) -> String {
    format!("identity-{}.json", crate::versions::hex(&Sha256::digest(endpoint)[..16]))
}

/// The path without symbolic links, `.` and `..`. A part that does not exist or cannot be read stays as it is, and
/// so does a link that leads to itself.
#[cfg(unix)]
pub(crate) fn real_path(path: &Path) -> std::io::Result<PathBuf> {
    use std::collections::HashMap;
    use std::path::Component;
    enum Step {
        Part(std::ffi::OsString),
        Parent,
        Root,
        /// The link before this step was followed to its end.
        Followed(PathBuf),
    }
    fn steps(path: &Path) -> impl Iterator<Item = Step> + '_ {
        path.components().rev().filter_map(|part| match part {
            Component::Normal(name) => Some(Step::Part(name.to_owned())),
            Component::ParentDir => Some(Step::Parent),
            Component::RootDir => Some(Step::Root),
            Component::CurDir | Component::Prefix(_) => None,
        })
    }
    let mut left: Vec<Step> = steps(path).collect();
    if path.is_relative() {
        left.extend(steps(&std::env::current_dir()?));
    }
    // `None` while a link is followed.
    let mut links: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let mut real = PathBuf::from("/");
    while let Some(step) = left.pop() {
        let name = match step {
            Step::Part(name) => name,
            Step::Parent => {
                real.pop();
                continue;
            }
            Step::Root => {
                real = PathBuf::from("/");
                continue;
            }
            Step::Followed(link) => {
                links.insert(link, Some(real.clone()));
                continue;
            }
        };
        let next = real.join(name);
        real = match links.get(&next) {
            Some(Some(end)) => end.clone(),
            Some(None) => next,
            None => match std::fs::read_link(&next) {
                Ok(target) => {
                    links.insert(next.clone(), None);
                    left.push(Step::Followed(next));
                    left.extend(steps(&target));
                    continue;
                }
                Err(_) => next,
            },
        };
    }
    Ok(real)
}

/// The identity file of the broker at this socket. Two brokers never share a sequence number.
#[cfg(unix)]
pub fn file_name(socket: &Path) -> std::io::Result<String> {
    use std::os::unix::ffi::OsStrExt;
    Ok(name_of(real_path(socket)?.as_os_str().as_bytes()))
}

/// The identity file of the broker at this pipe.
#[cfg(windows)]
pub fn file_name(socket: &Path) -> std::io::Result<String> {
    let own = crate::windows::pipe::own_pipe()?;
    Ok(pipe_file_name(&socket.to_string_lossy(), &own.to_string_lossy()))
}

/// The identity file of the broker at this Windows pipe.
///
/// The name of the default pipe holds the logon session, which changes at each sign-in. The default broker keeps
/// one file across sessions, and any other pipe gets its own.
pub fn pipe_file_name(pipe: &str, default_pipe: &str) -> String {
    if pipe.to_lowercase() == default_pipe.to_lowercase() {
        DEFAULT_PIPE_NAME.to_owned()
    } else {
        name_of(pipe.as_bytes())
    }
}

/// The private identity file of one broker endpoint.
#[derive(Clone, Debug)]
pub struct IdentityStore {
    folder: PrivateFolder,
    name: String,
}

impl IdentityStore {
    pub fn new(directory: &Path, name: &str) -> Result<Self, IdentityError> {
        let stem = name.strip_suffix(".json").unwrap_or_default();
        let valid = (1..=80).contains(&stem.len())
            && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            && !name.starts_with('.');
        if !valid {
            return Err(refused("invalid identity file name"));
        }
        Ok(IdentityStore { folder: PrivateFolder::new(directory), name: name.to_owned() })
    }

    pub fn path(&self) -> PathBuf {
        self.folder.path(&self.name)
    }

    /// The saved key, origin and sequence number.
    fn load(&self) -> Result<Option<(SecretKey, String, u64)>, IdentityError> {
        let Some(data) = self.folder.read(&self.name)? else { return Ok(None) };
        let parse = || {
            if data.len() > MAX_FILE {
                return None;
            }
            let Ok(Value::Object(mut saved)) = serde_json::from_slice(&data) else { return None };
            let key = take_text(&mut saved, "private_key")?;
            let origin = saved.get("origin")?.as_str()?.to_owned();
            let seq = saved.get("seq")?.as_u64()?;
            let valid = saved.len() == 3
                && equals(saved.get("version"), VERSION)
                && (1..=MAX_SEQ).contains(&seq)
                && canonical_origin(&origin).ok()? == origin;
            Some((key_from_pem(&key).filter(|_| valid)?, origin, seq))
        };
        parse().map(Some).ok_or_else(|| refused(format!("{} is malformed", self.path().display())))
    }

    fn save(&self, key: &SecretKey, origin: &str, seq: u64) -> Result<(), IdentityError> {
        let pem = key_to_pem(key);
        // Written in parts, so that no copy of the key stays in memory. Only its line ends need an escape.
        let mut text = Zeroizing::new(String::with_capacity(pem.len() * 2 + origin.len() + 128));
        text.push_str("{\n  \"version\": 1,\n  \"private_key\": \"");
        for line in pem.split_terminator('\n') {
            text.push_str(line);
            text.push_str("\\n");
        }
        text.push_str(&format!("\",\n  \"origin\": \"{origin}\",\n  \"seq\": {seq}\n}}\n"));
        self.folder.write(&self.name, text.as_bytes())
    }

    /// Sign the current origin. A new key starts at 1, and another origin than the saved one adds 1.
    ///
    /// The file is saved before the statement is used, so a number is never used again for another origin, even
    /// after a crash.
    pub fn announce(&self, origin: &str) -> Result<Identity, IdentityError> {
        let origin = canonical_origin(origin)?;
        let (key, seq, changed) = match self.load()? {
            None => (new_key(), 1, true),
            Some((key, saved, seq)) if saved == origin => (key, seq, false),
            Some((_, _, MAX_SEQ..)) => return Err(refused("the origin sequence number is exhausted")),
            Some((key, _, seq)) => (key, seq + 1, true),
        };
        if changed {
            self.save(&key, &origin, seq)?;
        }
        Identity::new(key, &origin, seq, changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::private_folder;

    const LOCAL: &str = "https://localhost:9443";
    const RELAY: &str = "https://abcdefghijkl.akdbx.link";

    fn store() -> (tempfile::TempDir, IdentityStore) {
        let (folder, path) = private_folder();
        (folder, IdentityStore::new(&path.join(DIRECTORY_NAME), "identity-test.json").unwrap())
    }

    #[test]
    fn signed_bytes_are_sorted_compact_json() {
        let key_id = "K".repeat(43);
        let statement = json!({"type": "akdbx-origin", "v": 1, "origin": LOCAL, "seq": 7, "key_id": key_id});
        let wanted =
            format!(r#"{{"key_id":"{key_id}","origin":"{LOCAL}","seq":7,"type":"akdbx-origin","v":1}}"#);
        assert_eq!(canonical_bytes(&statement), wanted.as_bytes());
    }

    #[test]
    fn a_new_key_starts_at_one_and_each_origin_change_adds_one() {
        let (_folder, store) = store();
        let first = store.announce(&format!("{LOCAL}/")).unwrap();
        assert_eq!((first.changed, first.origin.as_str(), first.seq), (true, LOCAL, 1));
        let again = store.announce(LOCAL).unwrap();
        assert_eq!((again.changed, again.seq, &again.key_id), (false, 1, &first.key_id));
        let moved = store.announce(RELAY).unwrap();
        assert_eq!((moved.changed, moved.seq, &moved.key_id), (true, 2, &first.key_id));
        // Never 1 again: the first statement stays older.
        let back = store.announce(LOCAL).unwrap();
        assert_eq!((back.seq, &back.key_id), (3, &first.key_id));
        assert_eq!(verify_message(&back.message(), Some(&first.public_key)).unwrap()["seq"], 3);
        let text = std::fs::read_to_string(store.path()).unwrap();
        let saved: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json::indented(&saved, 2) + "\n", text);
        assert_eq!((&saved["seq"], &saved["origin"]), (&json!(3), &json!(LOCAL)));
        let shown = format!("{back:?}{}{}", back.message(), back.summary());
        assert!(text.contains("PRIVATE KEY") && !shown.contains("PRIVATE"));
        assert_eq!(back.summary(), json!({"key_id": back.key_id, "origin": LOCAL, "seq": 3}));
    }

    #[test]
    fn a_saved_file_that_fails_a_check_is_refused() {
        let (_folder, store) = store();
        store.announce(LOCAL).unwrap();
        let good: Value = serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
        let malformed = format!("{} is malformed", store.path().display());
        let p384 = "-----BEGIN PRIVATE KEY-----\nMIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDA=\n-----END PRIVATE KEY-----\n";
        for (key, value) in [
            ("origin", json!(format!("{LOCAL}/path"))),
            ("seq", json!(0)),
            ("seq", json!(1.0)),
            ("seq", json!(1u64 << 53)),
            ("version", json!(2)),
            ("private_key", json!(p384)),
            ("private_key", json!(7)),
            ("extra", json!(1)),
        ] {
            let mut bad = good.clone();
            bad[key] = value.clone();
            std::fs::write(store.path(), bad.to_string()).unwrap();
            assert_eq!(store.announce(LOCAL).unwrap_err().to_string(), malformed, "{key} {value}");
        }
        std::fs::write(store.path(), "{not json").unwrap();
        assert_eq!(store.announce(LOCAL).unwrap_err().to_string(), malformed);
        let mut last = good.clone();
        last["seq"] = MAX_SEQ.into();
        std::fs::write(store.path(), last.to_string()).unwrap();
        assert_eq!(store.announce(LOCAL).unwrap().seq, MAX_SEQ);
        let exhausted = "the origin sequence number is exhausted";
        assert_eq!(store.announce(RELAY).unwrap_err().to_string(), exhausted);
    }

    #[test]
    fn only_https_origins_are_signed_and_in_the_browser_form() {
        let (_folder, store) = store();
        for bad in [
            "http://localhost:9443",
            "https://user:pw@localhost",
            "ftp://example.test",
            "https://",
            "https://exa mple.test",
            "https://ÿ.example",
            "https://a_b.example",
            "https://a.example:0",
            "",
        ] {
            assert!(store.announce(bad).is_err(), "{bad}");
        }
        assert!(!store.path().exists());
        assert_eq!(canonical_origin("https://localhost:443").unwrap(), "https://localhost");
        assert_eq!(canonical_origin("https://[::1]:9443/").unwrap(), "https://[::1]:9443");
        assert_eq!(canonical_origin("https://[::1]").unwrap(), "https://[::1]");
    }

    #[cfg(unix)]
    #[test]
    fn each_endpoint_has_its_own_file() {
        let (_folder, path) = private_folder();
        let name = |tail: &str| file_name(&path.join(tail)).unwrap();
        assert_eq!(name("a.sock"), name("x/../a.sock"));
        assert_ne!(name("a.sock"), name("b.sock"));
        std::fs::create_dir(path.join("real")).unwrap();
        std::os::unix::fs::symlink("real", path.join("link")).unwrap();
        std::os::unix::fs::symlink("loop", path.join("loop")).unwrap();
        assert_eq!(name("link/a.sock"), name("real/a.sock"));
        assert_eq!(name("link/../a.sock"), name("a.sock"));
        assert_ne!(name("loop/a.sock"), name("a.sock"));
        assert!(IdentityStore::new(&path, &name("a.sock")).is_ok());
        for bad in ["../escape.json", ".hidden.json", ".json", "a.txt", "a/b.json"] {
            assert_eq!(IdentityStore::new(&path, bad).unwrap_err().to_string(), "invalid identity file name");
        }
    }

    #[test]
    fn the_default_pipe_keeps_one_file_across_logon_sessions() {
        let pipe =
            |session| format!(r"\\.\pipe\akdbx-S-1-5-21-1111111111-2222222222-3333333333-1001-{session}");
        assert_eq!(pipe_file_name(&pipe(1), &pipe(1).to_uppercase()), DEFAULT_PIPE_NAME);
        let work = pipe_file_name(r"\\.\pipe\akdbx-work", &pipe(1));
        assert_eq!(work, pipe_file_name(r"\\.\pipe\akdbx-work", &pipe(2)));
        assert_ne!(work, pipe_file_name(r"\\.\pipe\akdbx-home", &pipe(1)));
        assert_ne!(work, DEFAULT_PIPE_NAME);
    }

    #[test]
    fn a_changed_statement_fails() {
        let (_folder, store) = store();
        let identity = store.announce(LOCAL).unwrap();
        let good = identity.message();
        assert_eq!(verify_message(&good, None).unwrap(), good["statement"]);
        let changes: [&dyn Fn(&mut Value); 9] = [
            &|m| m["statement"]["origin"] = RELAY.into(),
            &|m| m["statement"]["seq"] = 99.into(),
            &|m| m["statement"]["extra"] = 1.into(),
            &|m| m["statement"]["v"] = 2.into(),
            &|m| m["statement"]["v"] = json!(1.0),
            &|m| m["statement"]["seq"] = (1u64 << 53).into(),
            &|m| m["statement"]["seq"] = true.into(),
            &|m| m["signature"] = "A".repeat(86).into(),
            &|m| drop(m.as_object_mut().unwrap().remove("signature")),
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut message = good.clone();
            change(&mut message);
            assert_eq!(verify_message(&message, None).unwrap_err().to_string(), INVALID_STATEMENT, "{index}");
        }
        let other = Identity::new(new_key(), LOCAL, 1, false).unwrap();
        let error = verify_message(&good, Some(&other.public_key)).unwrap_err().to_string();
        assert_eq!(error, "the origin statement is signed by another key");
        let mut message = good;
        message["statement"]["key_id"] = other.key_id.into();
        let error = verify_message(&message, None).unwrap_err().to_string();
        assert_eq!(error, "the origin statement names another key");
    }

    #[test]
    fn statements_of_a_channel_and_a_hardware_key_are_signed() {
        let identity = Identity::new(new_key(), LOCAL, 1, false).unwrap();
        let point = identity.key.public_key().to_sec1_bytes();
        let verify = |statement: &Value, signature: &str| {
            let signature = Signature::from_slice(&unbase64url(signature).unwrap()).unwrap();
            VerifyingKey::from_sec1_bytes(&point)
                .unwrap()
                .verify(&canonical_bytes(statement), &signature)
                .unwrap();
        };
        let request = identity.sign_hardware("00ff", 1234.9);
        assert_eq!(
            json::compact_sorted(&request["statement"]),
            format!(
                r#"{{"challenge":"00ff","issued":1234,"key_id":"{}","origin":"{LOCAL}","type":"akdbx-hardware","v":1}}"#,
                identity.key_id
            )
        );
        verify(&request["statement"], request["signature"].as_str().unwrap());
        let statement = json!({"type": "akdbx-channel", "v": 1, "key_id": identity.key_id, "broker_key": "AQI",
                               "extension_key": "AwQ"});
        verify(&statement, &identity.sign_channel(&[1, 2], &[3, 4]));
    }
}

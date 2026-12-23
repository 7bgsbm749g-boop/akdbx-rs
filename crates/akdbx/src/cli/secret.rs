//! `save-secret`: store a secret from standard input or a file without showing it.
//!
//! The secret is read here, checked, and sent once over the broker's private socket. It is never in an
//! argument, an environment variable, a temporary file, the output or an error text: each text here is fixed.

use super::general::metadata;
use super::output::{Step, answer, stop};
use super::receipt::{Fields, has_at_most};
use super::request::{Call, RequestError, Requests};
use crate::args::Matches;
use crate::json::{self, Object, Value, has_only};
use crate::protocol::MAX_MESSAGE;
use crate::writes::SECRET_SAVE_PROTOCOL;
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::Path;
use zeroize::Zeroizing;

const FIELD: &str = "password";
/// Keys and tokens are small. With its escapes and the metadata a request can still pass the limit of a
/// message; that is checked before anything is sent.
const MAX_BYTES: usize = 32 * 1024;
/// The largest input: the secret and one line ending.
const MAX_INPUT: usize = MAX_BYTES + 2;

const TOO_LARGE: &str = "input is larger than 32 KiB";
const NOT_READ: &str = "input could not be read";
const NOT_OPENED: &str = "file could not be opened (missing, unreadable or a symbolic link)";

type Input<T> = Result<T, &'static str>;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let capabilities = match broker.ping() {
        Ok(capabilities) => capabilities,
        Err(RequestError::NotRunning) => {
            return stop("broker is not running; secret not read; request not sent");
        }
        Err(_) => {
            return stop(
                "secret save not started: broker connection or capability check failed; request not sent",
            );
        }
    };
    if let Some(refusal) = refusal(&capabilities) {
        return Ok(answer(&refusal));
    }
    let refused = |reason: &str| stop(&format!("secret refused: {reason}; request not sent"));
    let secret = match read_secret(args) {
        Ok(secret) => secret,
        Err(reason) => return refused(reason),
    };
    let mut payload = Object::new();
    payload.insert("action".into(), args.word("command").into());
    payload.insert("secret_save_protocol".into(), SECRET_SAVE_PROTOCOL.into());
    payload.insert("metadata".into(), metadata(args));
    if let Some(handle) = args.text("handle") {
        payload.insert("handle".into(), handle.into());
    }
    if size(&payload, &secret) > MAX_MESSAGE {
        return refused("secret and metadata exceed the 64 KiB request limit after encoding");
    }
    payload.insert("secret".into(), secret.as_str().into());
    let mut started = false;
    let mut mark_started = || started = true;
    let call = Call { before_send: Some(&mut mark_started), ..Default::default() };
    let response = match broker.call(payload, call) {
        Ok(response) => response,
        Err(_) if !started => {
            return stop(
                "secret save not started: broker connection or message check failed; request not sent",
            );
        }
        Err(error) if error.is_connection() => {
            return stop(
                "secret save outcome uncertain: check status and search before any retry; do not save again \
                 automatically",
            );
        }
        Err(_) => {
            return stop(
                "secret save outcome unconfirmed: broker response rejected; check status and search before any \
                 retry",
            );
        }
    };
    if !is_receipt(args, &response) || repeats(&response, &secret) {
        return stop(
            "secret save outcome unconfirmed: receipt withheld; check status and search before any retry",
        );
    }
    Ok(answer(&Value::Object(response)))
}

/// Why this broker cannot save a secret now.
fn refusal(broker: &Object) -> Option<Value> {
    if !broker.has_protocol("secret_save_protocol", SECRET_SAVE_PROTOCOL)
        || broker.string("secret_save_field") != Some(FIELD)
    {
        return Some(json::refused(
            "broker lacks secret save protocol 1; require broker 0.19.0 or newer; secret not read; request not \
             sent",
        ));
    }
    if !broker.is_false("locked") {
        let mut refusal = json::refused("vault locked; secret not read; request not sent");
        if let Some(url) = broker.string("unlock_url") {
            refusal["unlock_url"] = url.into();
        }
        if broker.is_true("unlock_blocked") {
            refusal["unlock_blocked"] = true.into();
        }
        return Some(refusal);
    }
    let available = broker.is_false("recovery_required") && broker.is_true("writes_available");
    (!available).then(|| {
        json::refused("private writes unavailable or recovery required; secret not read; request not sent")
    })
}

/// The bytes of the request with this secret.
fn size(payload: &Object, secret: &str) -> usize {
    // Room for the longest escape of each byte from the start, so that no copy stays in a smaller buffer.
    let mut text = Zeroizing::new(String::with_capacity(6 * secret.len() + 2));
    json::string(secret, true, &mut text);
    json::compact(&Value::Object(payload.clone())).len() + r#","secret":"#.len() + text.len()
}

fn is_receipt(args: &Matches, response: &Object) -> bool {
    let saved = if args.is_set("handle") { "updated" } else { "created" };
    if response.succeeded() {
        return has_only(response, &["ok", "state", "saved", "metadata"])
            && response.string("state") == Some("saved")
            && response.string("saved") == Some(saved)
            && response.get("metadata") == Some(&metadata(args));
    }
    response.string("error").is_some()
        && has_at_most(response, &["ok", "error", "unlock_url", "unlock_blocked"])
}

/// Whether a refusal has the secret in one of its values. A success has a fixed form.
fn repeats(response: &Object, secret: &str) -> bool {
    let has_secret = |value: &Value| match value {
        Value::String(text) => text.contains(secret),
        Value::Bool(true) => "True".contains(secret),
        Value::Bool(false) => "False".contains(secret),
        value => json::compact(value).contains(secret),
    };
    !response.succeeded() && response.values().any(has_secret)
}

// ----- the input -----

fn read_secret(args: &Matches) -> Input<Zeroizing<String>> {
    decode(match args.text("file") {
        Some(path) if !args.flag("stdin") => read_file(Path::new(path))?,
        _ => read_stdin()?,
    })
}

/// The text without one line ending at its end.
fn decode(mut data: Zeroizing<Vec<u8>>) -> Input<Zeroizing<String>> {
    if data.len() > MAX_INPUT {
        return Err(TOO_LARGE);
    }
    if data.ends_with(b"\n") {
        data.pop();
        if data.ends_with(b"\r") {
            data.pop();
        }
    }
    if data.is_empty() {
        return Err("input is empty");
    }
    if data.len() > MAX_BYTES {
        return Err(TOO_LARGE);
    }
    let text = std::str::from_utf8(&data);
    let text = text.map_err(|_| "input is not UTF-8 text; binary files are not supported")?;
    if text.starts_with('\u{feff}') {
        return Err("input starts with a byte order mark");
    }
    if text.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        return Err("input has control characters or more than one line");
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// At most one byte more than the limit, so that a larger input is seen.
fn read_all(source: File) -> io::Result<Zeroizing<Vec<u8>>> {
    // Room for the whole input from the start, so that no copy stays in a smaller buffer.
    let mut data = Zeroizing::new(Vec::with_capacity(MAX_INPUT + 1));
    source.take(MAX_INPUT as u64 + 1).read_to_end(&mut data)?;
    Ok(data)
}

fn read_stdin() -> Input<Zeroizing<Vec<u8>>> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err("standard input is a terminal; pipe the secret instead of typing it");
    }
    // The stream's own buffer would keep a copy, so the read uses a second handle.
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&input).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&input).try_clone_to_owned();
    let handle = handle.map_err(|_| "standard input is unavailable")?;
    read_all(File::from(handle)).map_err(|_| NOT_READ)
}

/// The content of a regular file that is named without a symbolic link at the end of its path.
fn read_file(path: &Path) -> Input<Zeroizing<Vec<u8>>> {
    let file = open(path)?;
    let info = file.metadata().map_err(|_| "file could not be read")?;
    if info.len() > MAX_INPUT as u64 {
        return Err(TOO_LARGE);
    }
    read_all(file).map_err(|_| "file could not be read")
}

#[cfg(unix)]
fn open(path: &Path) -> Input<File> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;

    let named = path.symlink_metadata().map_err(|_| NOT_OPENED)?;
    if named.is_symlink() {
        return Err(NOT_OPENED);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty()).map_err(|_| NOT_OPENED)?);
    let info = file.metadata().map_err(|_| "file could not be read")?;
    if !info.is_file() {
        return Err("path is not a regular file");
    }
    if (info.dev(), info.ino()) != (named.dev(), named.ino()) {
        return Err("file changed while it was opened");
    }
    Ok(file)
}

#[cfg(windows)]
fn open(path: &Path) -> Input<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const REPARSE_POINT: u32 = 0x400;

    // A link opens as the link itself, so the check and the read use the same file.
    let file = File::options().read(true).custom_flags(OPEN_REPARSE_POINT).open(path);
    let file = file.map_err(|_| NOT_OPENED)?;
    let info = file.metadata().map_err(|_| "file could not be read")?;
    if info.file_attributes() & REPARSE_POINT != 0 {
        return Err(NOT_OPENED);
    }
    if info.is_file() { Ok(file) } else { Err("path is not a regular file") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(data: &[u8]) -> Input<String> {
        decode(Zeroizing::new(data.to_vec())).map(|text| text.to_string())
    }

    #[test]
    fn exactly_one_line_ending_is_removed() {
        for (data, text) in [
            (&b"abc"[..], "abc"),
            (b"abc\n", "abc"),
            (b"abc\r\n", "abc"),
            (b" a b ", " a b "),
            ("p\u{e4}ss\u{1f600}\n".as_bytes(), "p\u{e4}ss\u{1f600}"),
        ] {
            assert_eq!(decoded(data).as_deref(), Ok(text));
        }
        assert_eq!(decoded(&[b'x'; MAX_BYTES]).unwrap().len(), MAX_BYTES);
        assert_eq!(decoded(&[&[b'x'; MAX_BYTES][..], b"\r\n"].concat()).unwrap().len(), MAX_BYTES);
    }

    #[test]
    fn an_unusable_input_is_refused_with_a_fixed_text() {
        let lines = "input has control characters or more than one line";
        for (data, reason) in [
            (&b""[..], "input is empty"),
            (b"\n", "input is empty"),
            (b"\r\n", "input is empty"),
            (b"a\n\n", lines),
            (b"a\r", lines),
            (b"a\0b", lines),
            ("a\u{2028}b".as_bytes(), lines),
            ("a\u{85}b".as_bytes(), lines),
            (b"\xff\xfe", "input is not UTF-8 text; binary files are not supported"),
            (b"\xef\xbb\xbfabc", "input starts with a byte order mark"),
            (&[b'x'; MAX_BYTES + 1], TOO_LARGE),
            (&[b'x'; MAX_INPUT + 1], TOO_LARGE),
        ] {
            assert_eq!(decoded(data), Err(reason));
        }
    }

    #[test]
    fn the_size_is_that_of_the_whole_message() {
        let mut payload = Object::new();
        payload.insert("action".into(), "save-secret".into());
        for secret in ["abc", "\"\\\u{e4}\u{1f600}"] {
            let counted = size(&payload, secret);
            let mut whole = payload.clone();
            whole.insert("secret".into(), secret.into());
            assert_eq!(counted, json::compact(&Value::Object(whole)).len());
        }
    }

    #[test]
    fn a_refusal_that_repeats_the_secret_is_found() {
        let refusal = |error: &str| match json::refused(error) {
            Value::Object(refusal) => refusal,
            _ => unreachable!(),
        };
        assert!(repeats(&refusal("bad value hunter2!"), "hunter2"));
        assert!(!repeats(&refusal("vault locked"), "hunter2"));
        let mut other = refusal("vault locked");
        other.insert("unlock_blocked".into(), true.into());
        assert!(!repeats(&other, "hunter2"));
        other.insert("unlock_url".into(), "https://unlock.test/?token=hunter2".into());
        assert!(repeats(&other, "hunter2"));
    }
}

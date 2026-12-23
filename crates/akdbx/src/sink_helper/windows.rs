//! Sinks on Windows: the broker sends a value over a named pipe to a helper of the desktop user, and the helper
//! writes the file.
//!
//! The private configuration file of that user names the pipe and every file, so a request chooses only a name.

use super::{
    Config, MAX_SINKS, Result, Sink, SinkError, Writer, refusal, render, valid_env_key, valid_field,
    valid_origin, valid_sink_name,
};
use crate::json::{Value, has_only};
use crate::windows::names::pipe_name;
use zeroize::Zeroizing;

const PATH: SinkError =
    SinkError(std::borrow::Cow::Borrowed("sink path must be a normalized local Windows path"));
const CONFIG: SinkError =
    SinkError(std::borrow::Cow::Borrowed("invalid or unreadable private Windows sink configuration"));
const LINE_ENDINGS: SinkError =
    SinkError(std::borrow::Cow::Borrowed("mixed or unsupported sink file line endings"));

/// A name that Windows gives to a device, also with an ending.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end_matches(' ').to_uppercase();
    let numbered = ["COM", "LPT"].iter().any(|kind| {
        stem.strip_prefix(kind).is_some_and(|number| {
            let mut characters = number.chars();
            matches!(characters.next(), Some('1'..='9' | '¹' | '²' | '³')) && characters.next().is_none()
        })
    });
    numbered || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
}

/// An absolute path on a drive that has only one spelling and names something below the drive.
fn is_local_path(path: &str) -> bool {
    let Some((drive, rest)) = path.split_once(r":\") else { return false };
    let part = |part: &str| {
        !part.is_empty()
            && !matches!(part, "." | "..")
            && !part.ends_with([' ', '.'])
            && !part.contains(|c: char| c < ' ' || "<>:\"/|?*".contains(c))
            && !is_device(part)
    };
    drive.len() == 1 && drive.as_bytes()[0].is_ascii_alphabetic() && rest.split('\\').all(part)
}

pub fn check_path(path: &str) -> Result<()> {
    if is_local_path(path) { Ok(()) } else { Err(PATH) }
}

/// Read the sink file of the desktop user: `{"version": 1, "helper_pipe": PIPE, "sinks": {NAME: {...}}}`.
pub fn parse_config(data: &[u8]) -> Result<Config> {
    let sink = |(name, spec): (&String, &Value)| -> Option<Sink> {
        let spec =
            spec.as_object().filter(|spec| has_only(spec, &["entry_origin", "field", "path", "key"]))?;
        let get = |key: &str, valid: fn(&str) -> bool| {
            spec.get(key).and_then(Value::as_str).filter(|text| valid(text)).map(str::to_owned)
        };
        valid_sink_name(name).then_some(Sink {
            name: name.clone(),
            writer: Writer::WindowsPipe,
            field: get("field", valid_field)?,
            entry_origin: get("entry_origin", valid_origin)?,
            path: get("path", is_local_path)?,
            key: get("key", valid_env_key)?,
            owner: String::new(),
            group: String::new(),
            mode: 0,
            restart: None,
        })
    };
    let read = || -> Option<Config> {
        let raw: Value = serde_json::from_slice(data).ok()?;
        let raw = raw.as_object().filter(|raw| has_only(raw, &["version", "helper_pipe", "sinks"]))?;
        let pipe = raw.get("helper_pipe")?.as_str().and_then(|pipe| pipe_name(pipe).ok())?;
        let sinks = raw.get("sinks")?.as_object().filter(|sinks| sinks.len() <= MAX_SINKS)?;
        let known = raw.get("version")?.as_i64() == Some(1) && pipe.ends_with("-sinks");
        let sinks = sinks.iter().map(sink).collect::<Option<_>>()?;
        known.then(|| Config { sinks, helper_socket: Some(pipe.into()), ..Config::default() })
    };
    read().ok_or(CONFIG)
}

/// The new content of a sink file. A file with Windows line endings keeps them.
pub fn updated(existing: &[u8], key: &str, value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let pairs = existing.windows(2).filter(|pair| pair == b"\r\n").count();
    let data = if pairs == 0 {
        render(existing, key, value)?
    } else {
        if existing.iter().filter(|byte| **byte == b'\n').count() != pairs {
            return Err(LINE_ENDINGS);
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(existing.len()));
        for (index, byte) in existing.iter().enumerate() {
            if *byte != b'\r' || existing.get(index + 1) != Some(&b'\n') {
                plain.push(*byte);
            }
        }
        let plain = render(&plain, key, value)?;
        let lines = plain.iter().filter(|byte| **byte == b'\n').count();
        let mut data = Zeroizing::new(Vec::with_capacity(plain.len() + lines));
        for byte in plain.iter() {
            if *byte == b'\n' {
                data.push(b'\r');
            }
            data.push(*byte);
        }
        data
    };
    if data.len() > super::MAX_FILE { Err(refusal::FILE_SIZE) } else { Ok(data) }
}

#[cfg(windows)]
pub use system::{deliver, load_config, main, serve};

#[cfg(windows)]
mod system {
    use super::*;
    use crate::client_trust;
    use crate::json::{Object, json};
    use crate::protocol::{receive_message, send_message};
    use crate::runtime::client_sid;
    use crate::sink_helper::{MAX_CONFIG, MAX_FILE, PROTOCOL, check_value, sink_digest};
    use crate::windows::files::{
        Checked, checked, lock, parent, read_private, read_private_optional, replace_private, trusted_folder,
    };
    use crate::windows::handle::{Event, denied};
    use crate::windows::pipe::{Listener, PipeConnection, connect};
    use crate::windows::rules::PIPE_CLIENT_ACCESS;
    use std::io;
    use std::path::Path;
    use std::time::{Duration, Instant};
    use zeroize::Zeroize;

    const TIMEOUT: Duration = Duration::from_secs(5);
    const LOCK_NAME: &str = ".akdbx-sinks.lock";

    /// The sinks of a broker or of the helper, from a file that only this user and the system can open.
    pub fn load_config(path: &Path) -> Result<Config> {
        let read = || {
            check_path(path.to_str()?).ok()?;
            read_private(path, MAX_CONFIG as u64).ok()
        };
        parse_config(&read().ok_or(CONFIG)?.0)
    }

    /// Set the line of one sink. The lock covers the read, the change and the replacement, for every helper and every
    /// sink in this folder.
    fn write(sink: &Sink, value: &str) -> io::Result<()> {
        let refused = |error: SinkError| io::Error::other(error.0);
        check_value(value).map_err(refused)?;
        check_path(&sink.path).map_err(refused)?;
        let path = Path::new(&sink.path);
        let folder = parent(path);
        let _above = trusted_folder(folder)?;
        let _folder = checked(folder, Checked { folder: true, ..Checked::default() })?;
        let file = checked(&folder.join(LOCK_NAME), Checked::LOCK)?;
        let _lock = lock(file)?.ok_or_else(|| refused(refusal::BUSY))?;
        let read = || Ok::<_, io::Error>(read_private_optional(path, MAX_FILE as u64)?.map(Zeroizing::new));
        let before = read()?;
        let after = updated(before.as_ref().map_or(&[], |data| data.as_slice()), &sink.key, value)
            .map_err(refused)?;
        if before.as_ref() == Some(&after) {
            return Ok(());
        }
        if read()? != before {
            return Err(refused(refusal::FILE_CHANGED));
        }
        replace_private(path, &after, before.is_some())
    }

    fn handle(mut connection: PipeConnection, config: &Config) {
        let mut serve = || -> Option<()> {
            if let Some(peer) = connection.peer() {
                // Without a broker in its own account the caller is a broker of this user. With one, the access list
                // of the pipe lets in only this user and that account.
                peer.require_same_integrity().ok()?;
            }
            let mut request = receive_message(&mut connection, Some(Instant::now() + TIMEOUT)).ok()?;
            let value = match request.get_mut("value") {
                Some(Value::String(value)) => Some(Zeroizing::new(std::mem::take(value))),
                _ => None,
            };
            let text = |name: &str| request.get(name).and_then(Value::as_str);
            let sink = config.sink(text("sink")?)?;
            let known = has_only(&request, &["sink_protocol", "sink", "digest", "value"])
                && request.get("sink_protocol").and_then(Value::as_u64) == Some(PROTOCOL)
                && text("digest") == Some(&sink_digest(sink));
            known.then_some(())?;
            write(sink, &value?).ok()
        };
        let done = serve().is_some();
        connection.set_timeout(Some(TIMEOUT));
        let _ = send_message(&mut connection, &json!({"ok": done}));
    }

    /// A request that is erased after its use.
    struct Request(Value);

    impl Drop for Request {
        fn drop(&mut self) {
            if let Some(Value::String(value)) = self.0.get_mut("value") {
                value.zeroize();
            }
        }
    }

    /// Send a value to the helper of the desktop user. `Ok(false)`: the helper did not confirm it.
    ///
    /// A broker in its own account cannot open the processes of that user, so the pipe must belong to the user: no
    /// program of another account can make that user the owner of its pipe.
    pub fn deliver(pipe: &Path, sink: &Sink, value: &str) -> io::Result<bool> {
        let owner = client_sid();
        let mut connection = connect(pipe.to_str().unwrap_or_default(), owner.as_deref())?;
        if owner.is_none() {
            let peer = connection.peer().ok_or_else(|| denied("the sink helper is not known"))?;
            peer.require_same_integrity()?;
        }
        let request = Request(json!({
            "sink_protocol": PROTOCOL, "sink": sink.name, "digest": sink_digest(sink), "value": value,
        }));
        send_message(&mut connection, &request.0).map_err(io::Error::other)?;
        let reply: Object =
            receive_message(&mut connection, Some(Instant::now() + TIMEOUT)).map_err(io::Error::other)?;
        Ok(has_only(&reply, &["ok"]) && reply.get("ok") == Some(&Value::Bool(true)))
    }

    /// Serve the pipe of the helper, one request at a time. The broker account of an isolated setup may connect too.
    pub fn serve(config: &Config, stop: Option<&Event>) -> io::Result<()> {
        let broker = client_trust::broker_sid()
            .map_err(|_| io::Error::other("the trust file of the isolated setup fails its checks"))?;
        listen(config, broker, stop)
    }

    fn listen(config: &Config, broker: Option<String>, stop: Option<&Event>) -> io::Result<()> {
        let pipe = config.helper_socket.as_deref().and_then(Path::to_str).unwrap_or_default();
        let listener = Listener::with(pipe, broker, PIPE_CLIENT_ACCESS)?;
        listener.accept(stop, |connection| handle(connection, config))
    }

    /// The entry point of the helper: one argument, the configuration file. Return the exit status.
    pub fn main(arguments: &[std::ffi::OsString]) -> i32 {
        let [config] = arguments else {
            eprintln!("usage: akdbx {} CONFIG", crate::sink_helper::COMMAND);
            return 2;
        };
        let served =
            load_config(Path::new(config)).map_err(io::Error::other).and_then(|config| serve(&config, None));
        if served.is_err() {
            eprintln!("Windows sink helper unavailable; check its private configuration and pipe");
            return 1;
        }
        0
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testing::private_folder;
        use crate::windows::files::write_new;
        use std::sync::Arc;

        const SECRET: &str = "SynthSink-00112233445566778899aabbccddeeff";

        #[test]
        fn a_helper_writes_the_file_of_a_known_sink() {
            let (_keep, base) = private_folder();
            let path = base.join("app.env");
            write_new(&path, b"A=1\r\nKEY=old\r\n", false).unwrap();
            let pipe = format!(r"\\.\pipe\akdbx-test-{}-sinks", crate::random::hex(8));
            let spec = json!({"version": 1, "helper_pipe": pipe, "sinks": {"app": {
                "entry_origin": "https://a.example", "field": "client_secret", "path": path, "key": "KEY"}}});
            let file = base.join("sinks.json");
            write_new(&file, spec.to_string().as_bytes(), false).unwrap();
            let config = Arc::new(load_config(&file).unwrap());
            let stop = Arc::new(Event::new().unwrap());
            let helper = std::thread::spawn({
                let (config, stop) = (config.clone(), stop.clone());
                move || listen(&config, None, Some(&stop))
            });
            let sink = config.sink("app").unwrap();
            let limit = Instant::now() + TIMEOUT;
            while !matches!(deliver(Path::new(&pipe), sink, SECRET), Ok(true)) {
                assert!(Instant::now() < limit);
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(std::fs::read(&path).unwrap(), format!("A=1\r\nKEY={SECRET}\r\n").as_bytes());
            assert!(!deliver(Path::new(&pipe), sink, "two words").unwrap());
            let other = Sink { key: "OTHER".to_owned(), ..sink.clone() };
            assert!(!deliver(Path::new(&pipe), &other, SECRET).unwrap());
            stop.set();
            helper.join().unwrap().unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    use crate::sink_helper::sink_digest;

    #[test]
    fn a_path_has_one_spelling() {
        for path in [r"C:\a", r"z:\a b\c.env", r"C:\COM10\com", r"C:\é\.env"] {
            assert!(is_local_path(path), "{path}");
        }
        for path in [
            "",
            "C:",
            r"C:\",
            r"C:\a\",
            r"C:\a\\b",
            r"C:\a/b",
            r"C:a",
            r"\\s\h\a",
            r"C:\a\..\b",
            r"C:\.\a",
            r"C:\a.",
            r"C:\a \b",
            r"C:\a:b",
            r"C:\nul",
            r"C:\Com1.txt",
            r"C:\con .x",
            r"C:\lpt²",
            "C:\\a\u{1}",
            r"C:\a*",
            r"CC:\a",
        ] {
            assert!(!is_local_path(path), "{path}");
        }
    }

    fn file() -> Value {
        json!({"version": 1, "helper_pipe": r"\\.\pipe\akdbx-ann-sinks", "sinks": {"app": {
            "entry_origin": "https://a.example", "field": "client_secret", "path": r"C:\app\x.env", "key": "KEY"}}})
    }

    #[test]
    fn a_configuration_is_read_whole_or_not_at_all() {
        let config = parse_config(file().to_string().as_bytes()).unwrap();
        assert_eq!(config.helper_socket.as_deref(), Some(std::path::Path::new(r"\\.\pipe\akdbx-ann-sinks")));
        assert_eq!(
            sink_digest(config.sink("app").unwrap()),
            "ec3b31029e7badb11525ecda5718d760a55460012b0e6f9c0bd9d0aaa7f7ffc8"
        );
        let mut wrong = vec![json!([]), json!({})];
        for (place, value) in [
            ("/version", json!(1.0)),
            ("/version", json!(true)),
            ("/helper_pipe", json!(r"\\.\pipe\akdbx-ann")),
            ("/helper_pipe", json!(null)),
            ("/sinks", json!([])),
            ("/sinks/app/path", json!(r"C:\app\..\x.env")),
            ("/sinks/app/key", json!("1KEY")),
            ("/sinks/app/field", json!("password")),
            ("/sinks/app/entry_origin", json!("http://a.example")),
            ("/sinks/app", json!({"path": r"C:\x"})),
        ] {
            let mut changed = file();
            *changed.pointer_mut(place).unwrap() = value;
            wrong.push(changed);
        }
        let mut more = file();
        more["sinks"]["App"] = more["sinks"]["app"].clone();
        wrong.push(more);
        for wrong in wrong {
            assert_eq!(parse_config(wrong.to_string().as_bytes()), Err(CONFIG), "{wrong}");
        }
    }

    #[test]
    fn a_file_keeps_its_line_endings() {
        let new = |data: &[u8]| updated(data, "K", "v").map(|data| data.to_vec());
        assert_eq!(new(b"").unwrap(), b"K=v\n");
        assert_eq!(new(b"A=1\nK=x\n").unwrap(), b"A=1\nK=v\n");
        assert_eq!(new(b"A=1\r\nK=x\r\n").unwrap(), b"A=1\r\nK=v\r\n");
        assert_eq!(new(b"A=1\r\nB=2").unwrap(), b"A=1\r\nB=2\r\nK=v\r\n");
        assert_eq!(new(b"A=1\r\nB=2\n"), Err(LINE_ENDINGS));
        assert_eq!(new(b"A=1\r\r\n"), Err(refusal::FILE_QUOTES));
    }
}

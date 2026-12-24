//! Deliver a captured secret to a fixed sink that the operator configured.
//!
//! The broker writes a sink of its own account itself. A sink of another account goes to the helper of root over
//! a socket, after the broker proved that root serves it. Answers are receipts; no value ever crosses the
//! agent's requests, arguments, logs or error messages.

mod captures;

pub use captures::SecretCaptures;

use crate::failure::{Failure, Outcome};
#[cfg(unix)]
use crate::sink_helper::Writer;
use crate::sink_helper::{Config, Sink, SinkError};

/// The answer when a delivery failed without a fixed text of its own.
pub const DELIVERY_FAILED: &str = "secret delivery failed; check the sink before any retry";

impl From<SinkError> for crate::failure::Failure {
    fn from(error: SinkError) -> Self {
        crate::failure::Failure::Refused(error.0)
    }
}

/// Write a value to a sink. The result says whether the restart of its service worked, or is `None` without a
/// restart command. Use [`DELIVERY_FAILED`] for a failure without a text.
#[cfg(unix)]
pub fn deliver(config: &Config, sink: &Sink, value: &str) -> Outcome<Option<bool>> {
    match sink.writer {
        Writer::Direct => Ok(crate::sink_helper::Host::system().deliver(sink, value)?),
        Writer::RootHelper => {
            let path = config.helper_socket.as_deref().ok_or(Failure::Other)?;
            client::deliver(path, sink, value)
        }
        Writer::WindowsPipe => Err(Failure::Other),
    }
}

/// Send a value to the helper of the desktop user, which restarts no service.
#[cfg(windows)]
pub fn deliver(config: &Config, sink: &Sink, value: &str) -> Outcome<Option<bool>> {
    let pipe = config.helper_socket.as_deref().ok_or(Failure::Other)?;
    match crate::sink_helper::windows::deliver(pipe, sink, value) {
        Ok(true) => Ok(None),
        Ok(false) => {
            crate::failure::refuse("Windows sink delivery unconfirmed; check the sink before any retry")
        }
        Err(_) => Err(Failure::Other),
    }
}

/// The sinks of a broker. Without a file it has none; only this user and the system may be able to open a file.
#[cfg(windows)]
pub fn load_config(path: Option<&str>) -> Result<Config, SinkError> {
    path.map_or_else(|| Ok(Config::default()), |path| crate::sink_helper::windows::load_config(path.as_ref()))
}

#[cfg(unix)]
pub(crate) use client::connect;
#[cfg(unix)]
pub use client::load_config;

#[cfg(unix)]
mod client {
    use super::*;
    use crate::failure::refuse;
    use crate::json::{self, Object, Value};
    use crate::protocol::time_limit;
    use crate::runtime::{own_uid, peer_uid};
    use crate::sink_helper::{self, ERRORS, PROTOCOL, sink_digest};
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;
    use zeroize::Zeroizing;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    /// Longer than the lock wait and the restart of the helper together.
    const HELPER_TIMEOUT: Duration = Duration::from_secs(90);
    const LONGEST_REPLY: usize = 4096;
    const UNCONFIRMED: &str = "sink helper reply unconfirmed; check the sink before any retry";

    /// The sinks of a broker. Without a file it has none; a file must belong to root or to this account.
    pub fn load_config(path: Option<&str>) -> Result<Config, SinkError> {
        path.map_or_else(|| Ok(Config::default()), |path| sink_helper::load_config(path, &[0, own_uid()]))
    }

    impl From<io::Error> for Failure {
        fn from(_: io::Error) -> Self {
            Failure::Other
        }
    }

    /// Connect at once, or not at all: a listener with a full queue counts as busy.
    pub(crate) fn connect(path: &Path) -> io::Result<UnixStream> {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, connect, socket};
        let socket = socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
        rustix::io::ioctl_fionbio(&socket, true)?;
        connect(&socket, &SocketAddrUnix::new(path)?)?;
        rustix::io::ioctl_fionbio(&socket, false)?;
        Ok(socket.into())
    }

    fn check_socket(path: &Path) -> Outcome<()> {
        let socket = fs::symlink_metadata(path)?;
        let folder = fs::symlink_metadata(path.parent().ok_or(Failure::Other)?)?;
        if !socket.file_type().is_socket()
            || socket.uid() != 0
            || folder.uid() != 0
            || folder.mode() & 0o022 != 0
        {
            return refuse("sink helper socket is not root-owned");
        }
        Ok(())
    }

    /// Send the value to the helper only after the proof that its peer is root.
    pub(super) fn deliver(path: &Path, sink: &Sink, value: &str) -> Outcome<Option<bool>> {
        check_socket(path)?;
        let mut connection = connect(path)?;
        if peer_uid(&connection)? != 0 {
            return refuse("sink helper is not root");
        }
        exchange(&mut connection, sink, value)
    }

    /// The request as one line. Its only copy of the value is erased after use.
    fn request(sink: &Sink, value: &str) -> Zeroizing<String> {
        let texts = [
            ("sink", sink.name.as_str()),
            ("field", &sink.field),
            ("sink_digest", &sink_digest(sink)),
            ("value", value),
        ];
        // Room for each character as an escape, so that the text never moves.
        let room = texts.iter().map(|(key, text)| key.len() + 6 * text.len() + 8).sum::<usize>() + 32;
        let mut line = Zeroizing::new(String::with_capacity(room));
        line.push_str(&format!("{{\"sink_protocol\": {PROTOCOL}"));
        for (key, text) in texts {
            line.push_str(", \"");
            line.push_str(key);
            line.push_str("\": ");
            let mut quoted = Value::String(text.to_owned());
            let spelled = Zeroizing::new(json::spaced(&quoted));
            line.push_str(&spelled);
            if let Value::String(text) = &mut quoted {
                zeroize::Zeroize::zeroize(text);
            }
        }
        line.push_str("}\n");
        line
    }

    pub(super) fn exchange(connection: &mut UnixStream, sink: &Sink, value: &str) -> Outcome<Option<bool>> {
        connection.set_write_timeout(Some(CONNECT_TIMEOUT))?;
        connection.write_all(request(sink, value).as_bytes())?;
        connection.shutdown(Shutdown::Write)?;
        time_limit(connection.set_read_timeout(Some(HELPER_TIMEOUT)))?;
        let mut data = Vec::new();
        let mut chunk = [0; LONGEST_REPLY];
        while data.len() <= LONGEST_REPLY {
            match connection.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => data.extend_from_slice(&chunk[..size]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        let reply: Object = serde_json::from_slice(&data).map_err(|_| Failure::from(UNCONFIRMED))?;
        read_reply(&reply)
    }

    fn read_reply(reply: &Object) -> Outcome<Option<bool>> {
        if json::has_only(reply, &["ok", "error"]) && reply["ok"] == false {
            // Any text that is not one of the helper's own is withheld.
            return match reply["error"].as_str().filter(|error| ERRORS.contains(error)) {
                Some(error) => refuse(format!("sink helper refused: {error}")),
                None => refuse("sink helper refused; nothing confirmed"),
            };
        }
        if json::has_only(reply, &["ok", "restarted"]) && reply["ok"] == true {
            match reply["restarted"] {
                Value::Null => return Ok(None),
                Value::Bool(restarted) => return Ok(Some(restarted)),
                _ => {}
            }
        }
        refuse(UNCONFIRMED)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::json::{Value, json};
    use crate::runtime::own_uid;
    use crate::sink_helper::{Host, serve_connection, sink_digest, validate_sink};
    use crate::testing::private_folder;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::thread;

    const SECRET: &str = "SynthSink-00112233445566778899aabbccddeeff";

    fn sink(writer: &str) -> Sink {
        let definition = json!({
            "writer": writer, "field": "client_secret", "entry_origin": "https://login.example.com",
            "path": "/srv/app/x.env", "key": "APP_CLIENT_SECRET", "owner": "nobody", "group": "nogroup",
            "mode": "0600",
        });
        validate_sink("app-env", &definition).unwrap()
    }

    #[test]
    fn a_helper_socket_must_belong_to_root_before_a_value_is_sent() {
        if own_uid() == 0 {
            return;
        }
        let (_keep, base) = private_folder();
        let path = base.join("fake.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut config = Config { helper_socket: Some(path), ..Config::default() };
        let refused = Failure::from("sink helper socket is not root-owned");
        assert_eq!(deliver(&config, &sink("root-helper"), SECRET), Err(refused));
        // Nothing connected, so no value was sent.
        assert!(listener.accept().is_err());
        config.helper_socket = Some(base.join("absent.sock"));
        let failure = deliver(&config, &sink("root-helper"), SECRET).unwrap_err();
        assert_eq!(failure.text(DELIVERY_FAILED), DELIVERY_FAILED);
    }

    /// Send a value to a helper that gives this reply. Return the request too.
    fn reply(text: &'static str) -> (Outcome<Option<bool>>, String) {
        let (mut client, server) = UnixStream::pair().unwrap();
        let helper = thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(&server).read_line(&mut line).unwrap();
            (&server).write_all(text.as_bytes()).unwrap();
            line
        });
        let result = client::exchange(&mut client, &sink("root-helper"), SECRET);
        (result, helper.join().unwrap())
    }

    #[test]
    fn only_a_complete_receipt_confirms_a_delivery() {
        let (result, line) = reply("{\"ok\": true, \"restarted\": true}\n");
        assert_eq!(result, Ok(Some(true)));
        let digest = sink_digest(&sink("root-helper"));
        assert_eq!(
            line,
            format!(
                "{{\"sink_protocol\": 1, \"sink\": \"app-env\", \"field\": \"client_secret\", \
                 \"sink_digest\": \"{digest}\", \"value\": \"{SECRET}\"}}\n"
            )
        );
        assert_eq!(reply("{\"ok\": true, \"restarted\": null}").0, Ok(None));
        let unconfirmed = "sink helper reply unconfirmed; check the sink before any retry";
        for (text, error) in [
            ("{\"ok\": false, \"error\": \"unknown sink\"}", "sink helper refused: unknown sink"),
            ("{\"ok\": false, \"error\": \"made up\"}", "sink helper refused; nothing confirmed"),
            ("{\"ok\": false, \"error\": 5}", "sink helper refused; nothing confirmed"),
            ("{\"ok\": true, \"restarted\": \"yes\"}", unconfirmed),
            ("{\"ok\": true, \"restarted\": true, \"value\": 1}", unconfirmed),
            ("{\"ok\": true}", unconfirmed),
            ("[]", unconfirmed),
            ("", unconfirmed),
        ] {
            assert_eq!(reply(text).0, Err(Failure::from(error)), "{text}");
        }
    }

    #[test]
    fn the_helper_understands_the_request() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        // The definition differs, so the helper reads the request to its digest and writes nothing.
        let mut config = Config { sinks: vec![sink("root-helper")], ..Config::default() };
        config.sinks[0].mode = 0o640;
        config.broker_uids.insert(own_uid());
        let helper = thread::spawn(move || serve_connection(&Host::system(), &mut server, &config));
        let error = client::exchange(&mut client, &sink("root-helper"), SECRET).unwrap_err();
        helper.join().unwrap();
        let text =
            "sink helper refused: sink definition changed since the broker started; restart the broker";
        assert_eq!(error, Failure::from(text));
    }

    #[test]
    fn a_broker_without_a_sink_file_has_no_sinks() {
        assert_eq!(load_config(None).unwrap(), Config::default());
        assert!(load_config(Some("relative.json")).is_err());
        let answer: Value = Failure::from(load_config(Some("/")).unwrap_err()).answer(DELIVERY_FAILED);
        assert_eq!(answer["error"], "sink configuration path must be absolute and normalized");
    }
}

//! The trust file of a Windows user.

use super::{TrustError, VERSION, unlock_origin};
use crate::json::Value;
use crate::relay::equals;
use crate::windows::names::{capture_pipe, is_account_sid, is_canonical_sid, pipe_name};
use std::path::Path;

/// The content of the trust file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    pub broker_sid: String,
    pub pipe: String,
    pub capture_pipe: String,
    pub unlock_origin: Option<String>,
}

/// The text of a JSON file. Windows PowerShell writes UTF-8 with a byte order mark, and UTF-16 when it redirects
/// output. Without a mark, the zero bytes of the first characters show the encoding.
fn json_text(data: &[u8]) -> Option<String> {
    let wide = |data: &[u8], little: bool| {
        let (units, rest) = data.as_chunks::<2>();
        let unit =
            |bytes: &[u8; 2]| if little { u16::from_le_bytes(*bytes) } else { u16::from_be_bytes(*bytes) };
        let units: Vec<u16> = units.iter().map(unit).collect();
        rest.is_empty().then(|| String::from_utf16(&units).ok()).flatten()
    };
    let long = |data: &[u8], little: bool| {
        let (units, rest) = data.as_chunks::<4>();
        let unit =
            |bytes: &[u8; 4]| if little { u32::from_le_bytes(*bytes) } else { u32::from_be_bytes(*bytes) };
        rest.is_empty().then(|| units.iter().map(|bytes| char::from_u32(unit(bytes))).collect()).flatten()
    };
    let zero = |index: usize| data.get(index) == Some(&0);
    match data {
        [0xff, 0xfe, 0, 0, rest @ ..] => long(rest, true),
        [0, 0, 0xfe, 0xff, rest @ ..] => long(rest, false),
        [0xff, 0xfe, rest @ ..] => wide(rest, true),
        [0xfe, 0xff, rest @ ..] => wide(rest, false),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8(rest.to_vec()).ok(),
        [_, _, _, _, ..] if zero(0) => {
            if zero(1) {
                long(data, false)
            } else {
                wide(data, false)
            }
        }
        [_, _, _, _, ..] if zero(1) => {
            if zero(2) && zero(3) {
                long(data, true)
            } else {
                wide(data, true)
            }
        }
        [0, _] => wide(data, false),
        [_, 0] => wide(data, true),
        _ => String::from_utf8(data.to_vec()).ok(),
    }
}

/// Check the content of the trust file of the user `own`. `path` is only for the messages.
pub fn parse(path: &Path, own: &str, data: &[u8]) -> Result<Content, TrustError> {
    let path = path.display();
    let refuse = |reason: &str| TrustError(format!("{path}{reason}"));
    let value: Value = json_text(data)
        .and_then(|text| serde_json::from_str(&text).ok())
        .ok_or_else(|| refuse(" is not valid JSON"))?;
    let known = ["version", "broker_sid", "pipe", "unlock_origin"];
    let value = value
        .as_object()
        .filter(|value| value.keys().all(|key| known.contains(&key.as_str())))
        .filter(|value| equals(value.get("version"), VERSION))
        .ok_or_else(|| {
            refuse(&format!(" needs version {VERSION} and only broker_sid, pipe and unlock_origin"))
        })?;
    let text = |name: &str| value.get(name).and_then(Value::as_str);
    let broker_sid = text("broker_sid")
        .filter(|sid| is_account_sid(sid) && is_canonical_sid(sid) && *sid != own)
        .ok_or_else(|| refuse(": broker_sid must be the SID of another user account (S-1-5-21-...)"))?;
    let pipe = text("pipe").and_then(|pipe| Some((pipe_name(pipe).ok()?, capture_pipe(pipe).ok()?)));
    let (pipe, capture_pipe) = pipe.ok_or_else(|| refuse(r": pipe must be a \\.\pipe\akdbx-NAME pipe"))?;
    Ok(Content {
        broker_sid: broker_sid.to_owned(),
        pipe: pipe.to_owned(),
        capture_pipe,
        unlock_origin: unlock_origin(&path, value)?,
    })
}

/// The broker that the administrator set for this user, or `None` when there is no trust file.
#[cfg(windows)]
pub fn load() -> Result<Option<super::Trusted>, TrustError> {
    use crate::windows::files::{MachineFileError, program_files, read_machine_file};
    use crate::windows::process::own_identity;

    let refuse = |message: String| Err(TrustError(message));
    let (Ok(programs), Ok(own)) = (program_files(), own_identity()) else {
        // Never a broker of this user instead, because the file can exist.
        return refuse("cannot find the trust file of this user under Program Files".to_owned());
    };
    let path = programs.join("akdbx").join("trust").join(format!("client-{}.json", own.sid));
    let shown = path.display();
    let data = match read_machine_file(&path, super::MAX_SIZE) {
        Ok(data) => data,
        Err(MachineFileError::Missing) => return Ok(None),
        Err(MachineFileError::Unsafe(_)) => {
            return refuse(format!(
                "{shown} and every folder above it must belong to the system or Administrators, and no other account \
                 may change them"
            ));
        }
        Err(MachineFileError::TooLarge) => return refuse(format!("{shown} is too large")),
        Err(MachineFileError::Io(_)) => return refuse(format!("cannot read {shown} safely")),
    };
    let Content { broker_sid, pipe, capture_pipe, unlock_origin } = parse(&path, &own.sid, &data)?;
    let (socket, capture_socket) = (pipe.into(), capture_pipe.into());
    Ok(Some(super::Trusted { broker_sid, socket, unlock_origin, capture_socket }))
}

/// The broker account of an isolated setup, or `None` for a broker of this user.
#[cfg(windows)]
pub fn broker_sid() -> Result<Option<String>, TrustError> {
    Ok(load()?.map(|trusted| trusted.broker_sid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    const FILE: &str = r"C:\Program Files\akdbx\trust\client-S-1-5-21-1-2-3-1001.json";
    const OWN: &str = "S-1-5-21-1-2-3-1001";

    fn good() -> Value {
        json!({"version": 1, "broker_sid": "S-1-5-21-1-2-3-1005", "pipe": r"\\.\pipe\akdbx-alice"})
    }

    fn read(data: &[u8]) -> Result<Content, String> {
        parse(Path::new(FILE), OWN, data).map_err(|error| error.to_string())
    }

    #[test]
    fn a_file_names_the_account_and_the_pipes() {
        let mut value = good();
        value["unlock_origin"] = json!("https://box.example.ts.net");
        let found = read(value.to_string().as_bytes()).unwrap();
        assert_eq!(found.broker_sid, "S-1-5-21-1-2-3-1005");
        assert_eq!(
            (found.pipe.as_str(), found.capture_pipe.as_str()),
            (r"\\.\pipe\akdbx-alice", r"\\.\pipe\akdbx-alice-capture")
        );
        assert_eq!(found.unlock_origin.as_deref(), Some("https://box.example.ts.net"));
    }

    #[test]
    fn each_encoding_of_json_is_read() {
        let text = good().to_string();
        let wide = |bytes: fn(u16) -> [u8; 2]| text.encode_utf16().flat_map(bytes).collect::<Vec<u8>>();
        let long =
            |bytes: fn(u32) -> [u8; 4]| text.chars().flat_map(|c| bytes(c as u32)).collect::<Vec<u8>>();
        for data in [
            text.clone().into_bytes(),
            [b"\xef\xbb\xbf", text.as_bytes()].concat(),
            wide(u16::to_le_bytes),
            wide(u16::to_be_bytes),
            [&b"\xff\xfe"[..], &wide(u16::to_le_bytes)].concat(),
            [&b"\xfe\xff"[..], &wide(u16::to_be_bytes)].concat(),
            long(u32::to_le_bytes),
            long(u32::to_be_bytes),
            [&b"\xff\xfe\0\0"[..], &long(u32::to_le_bytes)].concat(),
            [&b"\0\0\xfe\xff"[..], &long(u32::to_be_bytes)].concat(),
        ] {
            assert_eq!(read(&data).unwrap().pipe, r"\\.\pipe\akdbx-alice", "{:?}", &data[..8]);
        }
    }

    #[test]
    fn a_wrong_file_is_refused_with_its_reason() {
        let form = format!("{FILE} needs version 1 and only broker_sid, pipe and unlock_origin");
        let sid = format!("{FILE}: broker_sid must be the SID of another user account (S-1-5-21-...)");
        let pipe = format!(r"{FILE}: pipe must be a \\.\pipe\akdbx-NAME pipe");
        let origin =
            format!("{FILE}: unlock_origin must be an https origin without path, query or credentials");
        for data in [&b""[..], b"{", b"\xff", b"\xff\xfe{", b"\0", &[b'['; 100_000]] {
            assert_eq!(read(data).unwrap_err(), format!("{FILE} is not valid JSON"));
        }
        for (name, value, message) in [
            ("version", json!(2), &form),
            ("other", json!(1), &form),
            ("broker_sid", json!(OWN), &sid),
            ("broker_sid", json!("S-1-5-18"), &sid),
            ("broker_sid", json!("s-1-5-21-1-2-3-1005"), &sid),
            ("broker_sid", json!(5), &sid),
            ("pipe", json!(r"\\other\pipe\akdbx-alice"), &pipe),
            ("pipe", json!(r"\\.\pipe\akdbx-alice-capture"), &pipe),
            ("pipe", json!(null), &pipe),
            ("unlock_origin", json!("http://box"), &origin),
            ("unlock_origin", json!("https://box/x"), &origin),
            ("unlock_origin", json!(1), &origin),
        ] {
            let mut file = good();
            file[name] = value;
            assert_eq!(&read(file.to_string().as_bytes()).unwrap_err(), message, "{name}");
        }
    }
}

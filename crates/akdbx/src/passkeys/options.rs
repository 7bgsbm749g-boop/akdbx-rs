//! The options that a page gives to `navigator.credentials`.
//!
//! The extension writes every binary value as `{"$b64": text}`. A plain string is never binary.

use super::encoding::{decode, rp_id_valid};
use super::{ES256, PasskeyError, Refusal, Result};
use crate::json::{Object, Value};
use crate::quick_unlock::b64u;
use crate::site_url::Origin;

const MAX_BINARY: usize = 64 * 1024;
const MAX_NAME: usize = 256;
const MAX_CREDENTIALS: usize = 64;
const MAX_ALGORITHMS: usize = 32;

pub(super) const INVALID: PasskeyError =
    PasskeyError::Refused(Refusal::with_name("invalid request", "TypeError"));

/// How the page wants the authenticator to be attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attachment {
    Platform,
    CrossPlatform,
}

impl Attachment {
    pub fn name(self) -> &'static str {
        match self {
            Attachment::Platform => "platform",
            Attachment::CrossPlatform => "cross-platform",
        }
    }
}

/// A checked request for a new credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOptions {
    pub rp_id: String,
    /// The page's ID of the account, in Base64url.
    pub user_handle: String,
    pub username: String,
    pub challenge: Vec<u8>,
    /// The credentials that the account has already.
    pub exclude: Vec<Vec<u8>>,
    pub attachment: Attachment,
    pub cred_props: bool,
}

/// A checked request for a sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetOptions {
    pub rp_id: String,
    pub challenge: Vec<u8>,
    /// The credentials that the page takes. An empty list means any.
    pub allow: Vec<Vec<u8>>,
}

fn binary(value: Option<&Value>, low: usize, high: usize) -> Result<Vec<u8>> {
    let value = value.and_then(Value::as_object).filter(|value| value.len() == 1).ok_or(INVALID)?;
    let text = value.get("$b64").and_then(Value::as_str).ok_or(INVALID)?;
    decode(text, MAX_BINARY).filter(|data| (low..=high).contains(&data.len())).ok_or(INVALID)
}

fn text(value: &Value, limit: usize) -> Result<&str> {
    value.as_str().filter(|text| text.chars().count() <= limit).ok_or(INVALID)
}

fn optional_text(object: &Object, key: &str) -> Result<()> {
    object.get(key).map_or(Ok(()), |value| text(value, MAX_NAME).map(|_| ()))
}

fn descriptors(items: Option<&Value>) -> Result<Vec<Vec<u8>>> {
    let items = match items {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(items) => items.as_array().filter(|items| items.len() <= MAX_CREDENTIALS).ok_or(INVALID)?,
    };
    let known = items.iter().filter(|item| item.get("type").is_some_and(|kind| kind == "public-key"));
    known.map(|item| binary(item.get("id"), 1, 1023)).collect()
}

fn rp_id(value: Option<&Value>, origin: &Origin) -> Result<String> {
    let id = match value {
        None | Some(Value::Null) => &origin.host,
        Some(value) => text(value, 253)?,
    };
    if !rp_id_valid(id, origin) {
        return Err(Refusal::with_name(
            "passkey refused: the relying party ID is not valid for the page origin",
            "SecurityError",
        )
        .into());
    }
    Ok(id.to_owned())
}

/// An optional object. A page can also give an empty value of another type.
fn object<'a>(options: &'a Object, key: &str) -> Result<Option<&'a Object>> {
    match options.get(key) {
        None | Some(Value::Null | Value::Bool(false)) => Ok(None),
        Some(Value::Number(number)) if number.as_f64() == Some(0.0) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::Array(items)) if items.is_empty() => Ok(None),
        Some(Value::Object(object)) => Ok(Some(object)),
        Some(_) => Err(INVALID),
    }
}

impl CreateOptions {
    pub fn parse(options: &Object, origin: &Origin) -> Result<Self> {
        let rp = options.get("rp").and_then(Value::as_object).ok_or(INVALID)?;
        let user = options.get("user").and_then(Value::as_object).ok_or(INVALID)?;
        optional_text(rp, "name")?;
        let user_id = binary(user.get("id"), 1, 64)?;
        // Required, as in the browser. It may be empty.
        let username = text(user.get("name").ok_or(INVALID)?, MAX_NAME)?;
        optional_text(user, "displayName")?;
        let algorithms = options.get("pubKeyCredParams").and_then(Value::as_array).ok_or(INVALID)?;
        if algorithms.len() > MAX_ALGORITHMS {
            return Err(INVALID);
        }
        let es256 = |item: &Value| {
            item["type"] == "public-key" && item["alg"].as_f64().is_some_and(|alg| alg == ES256 as f64)
        };
        // An empty list means the defaults, and ES256 is one of them.
        if !algorithms.is_empty() && !algorithms.iter().any(es256) {
            let refusal = "passkey refused: the site accepts no ES256 key";
            return Err(Refusal::with_name(refusal, "NotSupportedError").into());
        }
        let selection = object(options, "authenticatorSelection")?;
        let attachment = selection.and_then(|selection| selection.get("authenticatorAttachment"));
        let extensions = object(options, "extensions")?;
        let props = extensions.and_then(|extensions| extensions.get("credProps"));
        Ok(CreateOptions {
            rp_id: rp_id(rp.get("id"), origin)?,
            user_handle: b64u(&user_id),
            username: username.to_owned(),
            challenge: binary(options.get("challenge"), 16, 1024)?,
            exclude: descriptors(options.get("excludeCredentials"))?,
            attachment: match attachment {
                Some(Value::Array(_) | Value::Object(_)) => return Err(PasskeyError::Failed),
                Some(name) if name == "cross-platform" => Attachment::CrossPlatform,
                _ => Attachment::Platform,
            },
            cred_props: props == Some(&Value::Bool(true)),
        })
    }
}

impl GetOptions {
    pub fn parse(options: &Object, origin: &Origin) -> Result<Self> {
        Ok(GetOptions {
            rp_id: rp_id(options.get("rpId"), origin)?,
            challenge: binary(options.get("challenge"), 16, 1024)?,
            allow: descriptors(options.get("allowCredentials"))?,
        })
    }
}

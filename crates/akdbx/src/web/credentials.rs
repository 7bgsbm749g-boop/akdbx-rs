//! The credentials in a page's form, and their check against the vault file or the open vault.
//!
//! Only wrong credentials count as a failed attempt. A key that gives no answer, a changed vault file or a setup
//! that is not there says nothing about the password.

use super::form::{Bytes, Form, Malformed, Part, Text};
use crate::broker::OpenVault;
use crate::broker::link::UnlockLink;
use crate::broker_name::isolated;
use crate::hardware_key::{HardwareKeyError, NO_KEY, NOT_TOUCHED};
use crate::persistence::{OpenError, VaultStore};
use crate::quick_unlock::{
    Assertion, MAX_CREDENTIAL_ID, PRF_BYTES, QuickUnlockError, SavedKeys, VerifyError, unb64u,
};
use crate::text;
use crate::unlock_keys::{MAX_RESPONSES, RESPONSE_BYTES, UnlockKeys, held_keys_match, parse_hex};
use akdbx_kdbx::{Vault, keyfile};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

/// The fields of a key file and of a hardware key.
pub(crate) const KEY_FIELDS: [&str; 5] = ["keyfile", "challenge", "response", "hardware", "hardware_route"];
/// The credential of a security key, its secret, and its signed answer.
pub(crate) const QUICK_FIELDS: [&str; 5] =
    ["quick_credential", "quick_prf", "quick_client", "quick_auth", "quick_signature"];
const CHALLENGE_BYTES: usize = 64;

pub(crate) const HARDWARE_CHANGED: &str = "The vault changed after this page opened. This attempt did not count \
                                           toward the link's limit. Try again with the hardware key.";

/// Opens the vault file with the password, the broker's own key file and the keys of the page.
pub type Opener = Box<
    dyn Fn(&Path, Option<&str>, Option<&Path>, Option<&UnlockKeys>) -> Result<OpenVault, OpenError>
        + Send
        + Sync,
>;

pub fn open_vault(
    database: &Path,
    password: Option<&str>,
    keyfile: Option<&Path>,
    keys: Option<&UnlockKeys>,
) -> Result<OpenVault, OpenError> {
    let store = VaultStore::new(database)?;
    let vault = store.open(password, keyfile, keys)?;
    Ok(OpenVault { vault: Arc::new(vault), store: Some(Arc::new(store)) })
}

/// The answer of a security key that was set up here before.
pub(crate) struct QuickAnswer {
    credential: Vec<u8>,
    prf: Bytes,
    client_data: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
}

/// The one way in which a form authenticates.
pub(crate) enum Credentials {
    Quick(QuickAnswer),
    /// A vault can have no master password. Then its key file or hardware key opens it.
    Password(Option<Text>, Option<UnlockKeys>),
}

/// `None` when the form does not come from a security key.
pub(crate) fn quick_answer(form: &Form) -> Result<Option<QuickAnswer>, Malformed> {
    if !QUICK_FIELDS.iter().any(|name| form.has(name)) {
        return Ok(None);
    }
    let has_password =
        form.has("password") && !matches!(form.all("password"), [Part::Text(text)] if text.is_empty());
    let known = |name: &str| name == "password" || QUICK_FIELDS.contains(&name);
    if has_password || !form.names().all(known) {
        return Err(Malformed);
    }
    let data = |name: &str, limit| match form.all(name) {
        [Part::Text(text)] => unb64u(text, limit).ok_or(Malformed),
        _ => Err(Malformed),
    };
    let [credential, prf, client, auth, signature] = QUICK_FIELDS;
    let answer = QuickAnswer {
        credential: data(credential, MAX_CREDENTIAL_ID)?,
        prf: Zeroizing::new(data(prf, PRF_BYTES)?),
        client_data: data(client, 4096)?,
        authenticator_data: data(auth, 4096)?,
        signature: data(signature, 1024)?,
    };
    if answer.prf.len() == PRF_BYTES { Ok(Some(answer)) } else { Err(Malformed) }
}

fn one<'a>(form: &'a Form, name: &str) -> Result<Option<&'a Part>, Malformed> {
    match form.all(name) {
        [] => Ok(None),
        [part] => Ok(Some(part)),
        _ => Err(Malformed),
    }
}

fn one_text<'a>(form: &'a Form, name: &str) -> Result<Option<&'a Text>, Malformed> {
    match one(form, name)? {
        Some(Part::Text(text)) => Ok(Some(text)),
        Some(Part::File(_)) => Err(Malformed),
        None => Ok(None),
    }
}

/// The password and the keys of a form.
///
/// The password may be empty only when the page brings a key: an uploaded key file, or the answers of a hardware
/// key on the browsing computer. The keys on the broker's computer never replace it, so the link alone cannot open
/// a vault.
pub(crate) fn password_and_keys(
    form: &Form,
    has_own_keyfile: bool,
) -> Result<(Option<Text>, Option<UnlockKeys>), Malformed> {
    let password = one_text(form, "password")?.ok_or(Malformed)?;
    let keyfile = match one(form, "keyfile")? {
        // A browser sends an empty part when the user chose no file.
        Some(Part::File(data)) => Some(data).filter(|data| !data.is_empty()),
        Some(Part::Text(_)) => return Err(Malformed),
        None => None,
    };
    if keyfile.is_some() && has_own_keyfile {
        return Err(Malformed);
    }
    let text = |name| one_text(form, name).map(|text| text.map(|text| text.as_str()));
    let hardware = text("hardware")?;
    if !matches!(hardware, None | Some("on"))
        || !matches!(text("hardware_route")?, None | Some("broker" | "browser"))
    {
        return Err(Malformed);
    }
    let texts = form.all("response");
    if texts.len() > MAX_RESPONSES {
        return Err(Malformed);
    }
    let mut responses: Vec<Bytes> = Vec::new();
    for part in texts {
        let Part::Text(answer) = part else { return Err(Malformed) };
        if !text::strip(answer).is_empty() {
            let answer = parse_hex(answer, RESPONSE_BYTES).ok_or(Malformed)?;
            if !responses.contains(&answer) {
                responses.push(answer);
            }
        }
    }
    let challenge = text("challenge")?;
    let mut keys = UnlockKeys { keyfile: keyfile.cloned(), ..UnlockKeys::default() };
    if responses.is_empty() {
        keys.broker_key = hardware.is_some();
    } else {
        let digits: String = text::words(challenge.unwrap_or_default()).collect();
        let size = digits.chars().count();
        if hardware.is_none() || !(2..=2 * CHALLENGE_BYTES).contains(&size) || size % 2 == 1 {
            return Err(Malformed);
        }
        keys.challenge = Some(parse_hex(&digits, size / 2).ok_or(Malformed)?.to_vec());
        keys.responses = responses;
    }
    if password.is_empty() && keys.responses.is_empty() {
        // The key file is then the only key of the user, so it must have one.
        let data = keys.keyfile.as_ref().ok_or(Malformed)?;
        keyfile::key(data).filter(|key| !key.is_empty()).ok_or(Malformed)?;
    }
    let password = Some(password.clone()).filter(|password| !password.is_empty());
    let has_keys = keys.keyfile.is_some() || keys.hardware();
    Ok((password, has_keys.then_some(keys)))
}

/// The credentials of a pairing or approval page, which accepts exactly one way to authenticate.
pub(crate) fn page_credentials(form: &Form, has_own_keyfile: bool) -> Result<Credentials, Malformed> {
    if let Some(answer) = quick_answer(form)? {
        return Ok(Credentials::Quick(answer));
    }
    if !form.names().all(|name| name == "password" || KEY_FIELDS.contains(&name)) {
        return Err(Malformed);
    }
    let (password, keys) = password_and_keys(form, has_own_keyfile)?;
    Ok(Credentials::Password(password, keys))
}

/// Why credentials were not accepted.
pub(crate) enum Refusal {
    /// The security key has no setup that works here. The text is for the page.
    Quick(String),
    Vault(OpenError),
    /// The answer could not be checked.
    Unchecked,
}

impl From<OpenError> for Refusal {
    fn from(error: OpenError) -> Self {
        Refusal::Vault(error)
    }
}

impl From<QuickUnlockError> for Refusal {
    fn from(error: QuickUnlockError) -> Self {
        Refusal::Quick(error.to_string())
    }
}

/// What the page shows for a refusal that counts as no failed attempt.
pub(crate) enum Problem {
    Quick(String),
    /// The hardware key gave no answer, or one for another challenge.
    HardwareKey(String),
    Other,
}

/// A fixed message as a sentence without its full stop.
pub(crate) fn sentence(message: &str) -> String {
    let mut rest = message.chars();
    rest.next().map_or_else(String::new, |first| first.to_uppercase().chain(rest).collect())
}

impl Refusal {
    /// `None` for wrong credentials.
    pub(crate) fn problem(&self, computer: &str) -> Option<Problem> {
        match self {
            Refusal::Quick(message) => Some(Problem::Quick(sentence(message))),
            Refusal::Vault(OpenError::Credentials) => None,
            Refusal::Vault(OpenError::ChallengeChanged) => {
                Some(Problem::HardwareKey(HARDWARE_CHANGED.to_owned()))
            }
            Refusal::Vault(OpenError::HardwareKey(error)) => {
                Some(Problem::HardwareKey(hardware_problem(*error, computer)))
            }
            Refusal::Vault(_) | Refusal::Unchecked => Some(Problem::Other),
        }
    }

    /// After the broker's own key gave nothing, the page offers the key of the browsing computer first. A late
    /// touch or a wrong password keeps the broker's key first.
    pub(crate) fn prefers_browser(&self, keys: Option<&UnlockKeys>) -> bool {
        keys.is_some_and(|keys| keys.broker_key)
            && matches!(self, Refusal::Vault(OpenError::HardwareKey(error)) if *error != NOT_TOUCHED)
    }
}

/// The page's text for a hardware key that gave no answer.
fn hardware_problem(error: HardwareKeyError, computer: &str) -> String {
    let problem = if error == NO_KEY {
        format!(
            "No hardware key was found on {}. Plug the key in there, or open this page on the computer with the key, \
             in a browser with the akdbx extension, and try again.",
            isolated(computer)
        )
    } else if error == NOT_TOUCHED {
        "The hardware key was not touched in time. Try again, and touch the key when it flashes.".to_owned()
    } else {
        format!("The hardware key did not answer: {error}.")
    };
    problem + " This attempt did not count toward the link's limit."
}

impl QuickAnswer {
    /// Check the signature for the page with this form action, and decrypt the saved keys.
    fn saved_keys(
        &self,
        link: &UnlockLink,
        action: &str,
    ) -> Result<(Option<Text>, Option<UnlockKeys>), Refusal> {
        let (rp_id, origin) = (link.rp_id().unwrap_or_default(), link.origin().unwrap_or_default());
        let answer = Assertion {
            credential: &self.credential,
            client_data: &self.client_data,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        };
        link.quick.verify(&rp_id, &origin, &answer, action).map_err(|error| match error {
            VerifyError::BadAssertion => Refusal::Vault(OpenError::Credentials),
            VerifyError::Refused(error) => error.into(),
            VerifyError::Malformed => Refusal::Unchecked,
        })?;
        let saved = link.quick.open(&rp_id, &self.credential, &self.prf)?;
        let (material, derived) = (saved.material, saved.derived);
        let keys = (material.is_some() || derived.is_some()).then(|| UnlockKeys {
            material,
            derived,
            ..UnlockKeys::default()
        });
        Ok((saved.password, keys))
    }

    /// Open the vault file. A setup that no longer opens it is removed, and one that opened it only after a key
    /// derivation gets the new result. The setup of a vault that had no key file gets nothing when the broker adds its
    /// own key file: a setup never holds more than the user saved in it, and the key file can change again.
    pub(crate) fn open(
        &self,
        link: &UnlockLink,
        opener: &Opener,
        action: &str,
    ) -> Result<OpenVault, Refusal> {
        let (password, keys) = self.saved_keys(link, action)?;
        let password = password.as_ref().map(|password| password.as_str());
        match opener(&link.database, password, link.keyfile.as_deref(), keys.as_ref()) {
            Err(OpenError::Credentials) => {
                let rp_id = link.rp_id().unwrap_or_default();
                let _ = link.quick.forget(&rp_id, Some(&self.credential));
                Err(QuickUnlockError::Stale.into())
            }
            result => {
                let opened = result?;
                let (material, derived) = keys
                    .as_ref()
                    .map_or((None, None), |keys| (keys.material.as_ref(), keys.derived.as_ref()));
                let has_all_keys = material.map(|key| key.as_slice()) == opened.vault.keyfile();
                if has_all_keys && opened.vault.derived_key().as_ref() != derived {
                    let rp_id = link.rp_id().unwrap_or_default();
                    // The vault is open. Without this the next unlock only takes longer.
                    let _ =
                        link.quick.renew(&rp_id, &self.credential, &self.prf, &SavedKeys::of(&opened.vault));
                }
                Ok(opened)
            }
        }
    }

    /// Check the open vault. Only the file can tell that a setup is old, so none is removed here.
    pub(crate) fn check(&self, link: &UnlockLink, vault: &Vault, action: &str) -> Result<(), Refusal> {
        let (password, keys) = self.saved_keys(link, action)?;
        let password = password.as_ref().map(|password| password.as_str());
        if held_keys_match(vault, password, keys.as_ref(), None)? {
            Ok(())
        } else {
            Err(Refusal::Quick("this key does not match the open vault".to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::form::parse_form;
    use super::*;

    fn read(form: &str) -> Result<(Option<Text>, Option<UnlockKeys>), Malformed> {
        password_and_keys(&parse_form(form.as_bytes(), true).unwrap(), false)
    }

    #[test]
    fn only_a_key_of_the_page_replaces_the_password() {
        let (password, keys) = read("password=p").unwrap();
        assert!(password.unwrap().as_str() == "p" && keys.is_none());
        let answer = "ab".repeat(RESPONSE_BYTES);
        let (password, keys) = read(&format!(
            "password=&hardware=on&challenge=00+ff&response={answer}&response={answer}&response="
        ))
        .unwrap();
        let keys = keys.unwrap();
        assert!(password.is_none() && !keys.broker_key);
        assert_eq!((keys.challenge.as_deref(), keys.responses.len()), (Some(&[0, 255][..]), 1));
        assert!(read("password=p&hardware=on&hardware_route=broker").unwrap().1.unwrap().broker_key);
        for bad in [
            "password=",
            "hardware=on",
            "password=&hardware=on",
            "password=p&password=q",
            "password=p&hardware=off",
            "password=p&hardware_route=other",
            "password=p&keyfile=text",
            &format!("password=p&response={answer}"),
            &format!("password=p&hardware=on&response={answer}"),
            &format!("password=p&hardware=on&challenge=0&response={answer}"),
            "password=p&hardware=on&challenge=00&response=ab",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_silent_key_is_no_failed_attempt() {
        let problem = |error: OpenError| Refusal::from(error).problem("Laptop");
        assert!(problem(OpenError::Credentials).is_none());
        let Some(Problem::HardwareKey(text)) = problem(NO_KEY.into()) else { panic!("no text") };
        assert!(text.contains("found on \u{2068}Laptop\u{2069}. ") && text.ends_with("the link's limit."));
        assert!(matches!(problem(OpenError::KeyFile), Some(Problem::Other)));
        let own = UnlockKeys { broker_key: true, ..UnlockKeys::default() };
        assert!(Refusal::Vault(NO_KEY.into()).prefers_browser(Some(&own)));
        assert!(!Refusal::Vault(NOT_TOUCHED.into()).prefers_browser(Some(&own)));
        assert!(!Refusal::Vault(NO_KEY.into()).prefers_browser(None));
        assert_eq!(sentence("this page expired"), "This page expired");
    }
}

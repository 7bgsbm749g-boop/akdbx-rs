//! Google's account sign-in in one run: the email, then the password and a code on the pages that follow.

use super::adb::Request;
use super::answers::Context;
use super::delivery::{is_true, refused};
use super::*;
use crate::target_error::DeliveryError;
use zeroize::Zeroizing;

/// The run opens a new sign-in, then each page may take the helper's 25-second wait.
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(140);
const STOPS: [&str; 4] = ["email", "password", "code", "submit"];

/// Gives the current code when the code field is ready for it. `None` ends the run.
pub type CodeSource<'a> = &'a dyn Fn() -> Option<Zeroizing<String>>;

/// The values of a Google sign-in.
#[derive(Clone, Copy)]
pub struct SignIn<'a> {
    pub email: &'a str,
    pub password: &'a str,
    pub code: Option<CodeSource<'a>>,
}

impl fmt::Debug for SignIn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInError {
    /// A refusal before the run.
    Android(AndroidError),
    Delivery(DeliveryError),
}

impl From<AndroidError> for SignInError {
    fn from(error: AndroidError) -> Self {
        SignInError::Android(error)
    }
}

impl From<DeliveryError> for SignInError {
    fn from(error: DeliveryError) -> Self {
        SignInError::Delivery(error)
    }
}

/// The input line that answers the helper. Only the code is ever given, and only when the helper asks for it.
fn answer_need(need: &str, code: Option<CodeSource<'_>>) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(code) = code.filter(|_| need == "code") else {
        return Ok(Some(Zeroizing::new(b"{}\n".to_vec())));
    };
    let code = code().ok_or(AndroidError::Failed)?;
    let code = Zeroizing::new(serde_json::to_string(code.as_str()).map_err(|_| AndroidError::Failed)?);
    Ok(Some(Zeroizing::new(format!("{{\"code\": {}}}\n", code.as_str()).into_bytes())))
}

impl AndroidTargets {
    /// Fill the email, then the password (and a code) on the pages that Google's sign-in shows next.
    ///
    /// Returns the receipt. A delivery error says whether a value may have reached the device.
    pub fn google_sign_in(
        &self,
        request: &Object,
        values: SignIn<'_>,
        ready: &dyn Fn() -> bool,
    ) -> std::result::Result<Object, SignInError> {
        const NOT_STARTED: DeliveryError = DeliveryError { started: false };
        const UNCERTAIN: DeliveryError = DeliveryError { started: true };
        let device = self.device(request)?;
        let link = self.link(&device);
        let ask = Request::new(json!({"op": "context"}));
        let context = link.helper(&ask, true, HELPER_TIMEOUT, None).and_then(|answer| Context::of(&answer));
        let context = context.map_err(|error| match error {
            AndroidError::Refused(_) => SignInError::Delivery(NOT_STARTED),
            AndroidError::Failed => SignInError::Android(error),
        })?;
        if context.speak_password {
            return Err(AndroidError::from(SPEAK_PASSWORD_REFUSAL).into());
        }
        if !ready() {
            return Err(NOT_STARTED.into());
        }
        let mut run = json!({"op": "google_sign_in", "boot_id": context.boot_id});
        run["email"] = Value::String(values.email.to_owned());
        run["password"] = Value::String(values.password.to_owned());
        let mut allowed = vec!["email", "password"];
        if values.code.is_some() {
            run["code"] = json!(true);
            allowed.push("code");
        }
        let mut answer = |need: &str| answer_need(need, values.code);
        let answer = link
            .helper(&Request::new(run), false, SIGN_IN_TIMEOUT, Some(&mut answer))
            .map_err(|_| UNCERTAIN)?;
        if !is_true(&answer, "ok") {
            return Err(refused(&answer).into());
        }
        let is_step = |step: &Value| step.as_str().is_some_and(|step| allowed.contains(&step));
        let steps = answer.get("steps").and_then(Value::as_array).filter(|steps| steps.iter().all(is_step));
        let stopped = answer.get("stopped_at").filter(|stop| !stop.is_null());
        let known_stop = stopped.is_none_or(|stop| stop.as_str().is_some_and(|stop| STOPS.contains(&stop)));
        let Some(steps) = steps.filter(|_| known_stop && !is_true(&answer, "uncertain")) else {
            return Err(UNCERTAIN.into());
        };
        let mut receipt = Object::new();
        receipt.insert("ok".into(), json!(true));
        receipt.insert("filled".into(), json!(steps));
        receipt.insert("target_delivery".into(), json!(DELIVERY));
        if let Some(stop) = stopped {
            receipt.insert("stopped_at".into(), stop.clone());
        }
        Ok(receipt)
    }
}

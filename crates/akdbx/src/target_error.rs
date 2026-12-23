//! Refusals and results of a pin and its fill, shared by the window and the browser routes.
//!
//! The texts are fixed: they never name a page, a field or a value.

use crate::json::{Value, json};
use crate::reasons;
use std::fmt;

pub const DELIVERY: &str = if cfg!(target_os = "macos") {
    "unavailable"
} else if cfg!(windows) {
    "win32-char-v1"
} else {
    "x11-send-event-v1"
};

/// `pin-target` with a browser slot: a window of that slot's Chrome on that slot's display.
pub const SLOT_PROTOCOL: i64 = 1;

/// Every password pin, also a read pin, names a page without focus.
pub const FOCUS_REFUSAL_PROTOCOL: i64 = 1;
pub const FOCUS_REFUSAL: &str = "autofill not started: the page does not have focus (bring the browser window to \
                                 the front and show the tab); pin again";

/// Why a target cannot be pinned or used. Callers answer with fixed texts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    /// The target is missing, changed or unsupported.
    Unavailable,
    /// No verified XWayland window for this pin.
    WaylandWindow,
    /// A check that ran before any secret refused; the code is one of `reasons::REASONS`.
    Refused(&'static str),
}

impl TargetError {
    /// The page has no focus or is hidden. The check reads only the top document, before any frame or selector.
    pub const PAGE_FOCUS: TargetError = TargetError::Refused("page-focus");

    /// The named refusal for a code of the table; any other code stays generic.
    pub fn named(reason: Option<&str>) -> Self {
        let known = reason.and_then(|reason| reasons::REASONS.iter().find(|item| item.0 == reason));
        known.map_or(TargetError::Unavailable, |item| TargetError::Refused(item.0))
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            TargetError::Refused(reason) => Some(reason),
            _ => None,
        }
    }
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason().unwrap_or("target unavailable"))
    }
}

impl std::error::Error for TargetError {}

/// A delivery that did not succeed. After `started`, the target may hold the value: nothing tries again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryError {
    pub started: bool,
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.started { "delivery uncertain" } else { "delivery not started" })
    }
}

impl std::error::Error for DeliveryError {}

pub fn capabilities() -> Value {
    if cfg!(target_os = "macos") {
        return json!({"target_fill_required": true, "target_fill_protocol": 1, "target_fill_delivery": DELIVERY,
                      "target_fill_modes": []});
    }
    let mut value = json!({"target_fill_required": true, "target_fill_protocol": 1,
                           "target_fill_delivery": DELIVERY,
                           "target_fill_modes": ["username", "totp", "sms-code"]});
    if !cfg!(windows) {
        value["target_slot_protocol"] = json!(SLOT_PROTOCOL);
    }
    value
}

pub fn focus_failure() -> Value {
    refusal("page-focus")
}

/// The answer for a named pin refusal. `reason` is a code of the table.
pub fn refusal(reason: &str) -> Value {
    reasons::refusal(reason, "autofill")
}

pub fn failure(started: bool) -> Value {
    let (error, delivery) = if started {
        ("autofill outcome uncertain: target delivery interrupted; do not retry automatically", "uncertain")
    } else {
        ("autofill not started: target unavailable, changed or unsupported; pin again", "not-started")
    };
    json!({"ok": false, "error": error, "delivery": delivery})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_have_their_fixed_texts() {
        assert_eq!(focus_failure()["error"], FOCUS_REFUSAL);
        assert_eq!(failure(false)["delivery"], "not-started");
        assert_eq!(failure(true)["delivery"], "uncertain");
        assert_eq!(TargetError::named(Some("page-focus")), TargetError::PAGE_FOCUS);
        assert_eq!(TargetError::named(Some("other")), TargetError::Unavailable);
        assert!(
            reasons::REASONS.iter().all(|item| TargetError::named(Some(item.0)).reason() == Some(item.0))
        );
    }
}

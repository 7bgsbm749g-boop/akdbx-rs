//! What each code of a refused passkey pin means.

const REASONS: [(&str, &str); 21] = [
    ("tab-url", "the tab no longer shows --top-url (read the address bar again, list frames, pin again)"),
    (
        "document",
        "the frame is not that tab's current top document (list frames again and pin the main frame)",
    ),
    ("busy", "too many armed passkey pins in this browser; wait 60 seconds"),
    ("spec", "the extension and the broker disagree on the pin format; update both"),
    ("relay-inject", "the browser refused the extension's script in this document"),
    ("relay-result", "the extension's script in this document gave no answer"),
    ("page-inject", "the browser refused the extension's page script in this document"),
    ("page-result", "the extension's page script gave no answer"),
    ("page-no-webauthn", "the page has no WebAuthn (navigator.credentials) in its top document"),
    ("page-locked", "the page locked navigator.credentials, so the extension cannot answer here"),
    ("install", "the extension could not prepare this document"),
    (
        "timeout",
        "the browser extension did not answer within 20 seconds (a busy page or a stopped service worker); pin \
         again, and restart the browser if it repeats",
    ),
    ("no-browser", "no paired browser has this page ID now (it reconnected or closed); list frames again"),
    ("frame-id", "the frame ID or top URL is malformed; use the values list-password-frames gave"),
    ("old-extension", "the browser runs a fill extension older than 0.22.0; update it"),
    ("pins-full", "too many open pins in the broker; wait 60 seconds"),
    (
        "channel-closed",
        "the browser's connection closed during the pin (the extension restarted or the browser closed); list \
         frames and pin again",
    ),
    (
        "reply",
        "the extension gave a reply the broker does not accept; update the extension and the broker together",
    ),
    ("reply-chain", "the extension reported a frame chain that does not match the pinned document"),
    (
        "refused",
        "the extension's service worker answered without a reason. If extension_browsers[].version is older than \
         0.23.1, update the extension. If it is 0.23.1 or newer, the browser runs older worker code than those \
         files (a restart does not change that): open chrome://extensions, click the reload icon on the akdbx card \
         once, pair again and pin again",
    ),
    ("op", "the extension does not know the pin operation; update it"),
];

pub(super) const UNTRUSTED: &str = "the extension cannot verify this broker's connection (its address is not \
    confirmed yet, for example after the update from an older per-deployment build, or the broker's identity key \
    changed), so it cannot send the page's request to the broker. In that browser open the akdbx toolbar popup and \
    follow its trust message: confirm the address with Trust this address only if it equals status \
    extension_trust.origin; for an identity warning follow the popup's steps. Then pin again";

const PARTS: [(&str, &str); 3] = [
    ("no-access", "the browser does not let the extension script this page (site access or a policy)"),
    ("frame-gone", "the document went away during the pin"),
    ("error-page", "the tab shows an error page"),
];

/// The steps of a pin that a code can start with.
const STEPS: [(&str, &str); 8] = [
    ("relay-", "its relay script"),
    ("page-", "its page script"),
    ("tab-", "the tab check"),
    ("document-", "the document check"),
    ("trust-", "the trust check"),
    ("arm-", "the arm"),
    ("call-", "the call around the arm"),
    ("", "the arm"),
];

fn text(table: &[(&str, &'static str)], code: &str) -> Option<&'static str> {
    table.iter().find(|item| item.0 == code).map(|item| item.1)
}

/// The text for a refusal code, or a general hint for one without its own text.
pub fn describe(reason: &str) -> String {
    if reason == "untrusted" {
        return UNTRUSTED.to_owned();
    }
    if let Some(text) = text(&REASONS, reason) {
        return text.to_owned();
    }
    for (prefix, step) in STEPS {
        let Some(rest) = reason.strip_prefix(prefix) else { continue };
        if let Some(part) = text(&PARTS, rest) {
            return if prefix.is_empty() { part.to_owned() } else { format!("{part} ({step})") };
        }
        if rest.starts_with("exception-") {
            return format!(
                "the extension hit an internal error ({rest}) in {step}; report it with this code"
            );
        }
    }
    "see the pin refusal reasons in the passkeys reference; list frames and pin again".to_owned()
}

//! The extension's part of the private page server: the page that pairs its key, and the identity of the broker.

use crate::broker::Broker;
use crate::broker_identity::Identity;
use crate::fill_approvals::Approved;
use crate::page_html::escape;
use crate::web::pairing::{self, Pairing, Texts};
use crate::web::{Exchange, Response, Routes};
use std::sync::Arc;

pub(super) const PAIR_ROUTE: &str = "/extension/pair";

const TEXTS: Texts = Texts {
    title: "Pair the browser extension",
    gone: "<p>This pairing link is not valid any more. A link expires after one hour or when the broker restarts, the \
           unlock link is blocked or a new unlock link is made.</p><p>Click the akdbx extension button again, then \
           choose <strong>Open the pairing page</strong> for a new link.</p>",
    confirm: "The extension shows this code",
    submit: "Pair the extension",
    busy: "Pairing the extension…",
    wait: "Pairing the extension. Please wait.",
    unconfirmed: "Pairing result not confirmed. Open the pairing page again from the akdbx extension.",
    passkey: "Pair with a passkey",
    again: "Open akdbx in the browser again.",
};

/// The paths of the browser extensions, for the page servers of this broker.
pub struct ExtensionRoutes {
    broker: Arc<Broker>,
}

impl ExtensionRoutes {
    pub fn new(broker: Arc<Broker>) -> Self {
        ExtensionRoutes { broker }
    }
}

impl Routes for ExtensionRoutes {
    fn serves(&self, path: &str) -> bool {
        path == PAIR_ROUTE
    }

    fn answer(&self, exchange: &mut Exchange<'_>) -> Option<Response> {
        pairing::answer(exchange, &ExtensionPairing(&self.broker))
    }

    fn issued(&self, path: &str, token: &str) -> bool {
        path == PAIR_ROUTE && self.broker.extension.pairing_issued(token)
    }

    fn identity(&self) -> Option<Arc<Identity>> {
        self.broker.extension.identity()
    }
}

/// The pairing links of the extensions.
struct ExtensionPairing<'a>(&'a Broker);

impl Pairing for ExtensionPairing<'_> {
    fn texts(&self) -> &'static Texts {
        &TEXTS
    }

    fn is_live(&self, token: &str) -> bool {
        self.0.extension.pairing_issued(token)
    }

    fn prompt(&self, token: &str) -> Option<String> {
        let code = self.0.extension.pairing_code(token)?;
        Some(format!(
            "<p>A browser extension wants to fill from your vault. Continue only if the akdbx extension popup on this \
             computer shows this code:</p><p class=\"pairing-code\">{}</p>",
            escape(&code)
        ))
    }

    fn ended(&self) -> &'static str {
        "<p>This pairing link is not valid any more. Click the akdbx extension button again for a new link.</p>"
    }

    fn expired(&self) -> &'static str {
        "<p>This pairing request expired. Open akdbx in the browser again.</p>"
    }

    fn approve(&self, token: &str) -> Approved {
        if !self.0.extension.approve(self.0, token) {
            return Approved::Gone;
        }
        Approved::Page {
            title: "Successfully paired",
            body:
                "<p>The extension stays paired until the browser or the broker restarts. You may close this \
                   page.</p>"
                    .to_owned(),
        }
    }
}

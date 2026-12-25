//! The phone's paths on the private page server: the page that pairs a phone, and the requests of the phone itself.

use super::requests::Reply;
use super::{API_ROUTE, Mobile, PAIR_ROUTE, code};
use crate::broker::Broker;
use crate::fill_approvals::Approved;
use crate::json::Value;
use crate::page_html::escape;
use crate::web::pairing::{self, Pairing, Texts};
use crate::web::{Exchange, JSON, Response, Routes, other_page};
use std::sync::Arc;

const MAX_BODY: usize = 96 * 1024;

const TEXTS: Texts = Texts {
    title: "Pair an Android device",
    gone: "<p>This Android link has expired or is invalid. Use <code>akdbx android pair</code> with the code on the \
           device for a new ten-minute link.</p>",
    confirm: "My phone shows this code and I approve these permissions",
    submit: "Pair Android",
    busy: "Pairing Android…",
    wait: "Pairing Android…",
    unconfirmed: "Check the pairing in AKDBX on your phone.",
    passkey: "Pair with a passkey",
    again: "Pair the phone again.",
};

/// The paths of the phones, for the page servers of this broker.
pub struct PhoneRoutes {
    broker: Arc<Broker>,
}

impl PhoneRoutes {
    pub fn new(broker: Arc<Broker>) -> Self {
        PhoneRoutes { broker }
    }
}

impl Routes for PhoneRoutes {
    fn serves(&self, path: &str) -> bool {
        matches!(path, PAIR_ROUTE | API_ROUTE)
    }

    fn answer(&self, exchange: &mut Exchange<'_>) -> Option<Response> {
        if exchange.request.path() == PAIR_ROUTE {
            return pairing::answer(exchange, &PhonePairing(&self.broker));
        }
        // The address of the requests has no query. With one it is an address that no component knows.
        if exchange.request.target != API_ROUTE {
            return other_page(exchange);
        }
        let reply = request(&self.broker.mobile, exchange).unwrap_or_else(Reply::denied);
        let response = Response::new(if reply.is_ok { 200 } else { 403 }, JSON, reply.body.as_bytes());
        // The client must not keep a connection that the broker closes.
        Some(response.with_header("Connection", "close"))
    }

    fn issued(&self, path: &str, token: &str) -> bool {
        let is_short = !token.is_empty() && token.chars().count() <= pairing::LONGEST_TOKEN;
        path == PAIR_ROUTE && is_short && self.broker.mobile.issued(token)
    }
}

/// The request of a phone. Only the server that ends TLS itself takes one, because the phone pins that server's key.
fn request(mobile: &Mobile, exchange: &mut Exchange<'_>) -> Option<Reply> {
    let request = exchange.request;
    let has_one = |name| request.headers(name).len() == 1;
    let is_plain = exchange.is_post()
        && exchange.site.local_origin.is_some()
        && exchange.identity().is_some()
        && request.headers("Origin").is_empty()
        && request.headers("Transfer-Encoding").is_empty()
        && request.headers("Content-Type") == [JSON]
        && has_one("Content-Length");
    if !is_plain {
        return None;
    }
    let raw = exchange.read_form(MAX_BODY)?;
    if exchange.expired() {
        return None;
    }
    let body: Value = serde_json::from_slice(&raw).ok()?;
    mobile.call(exchange.broker, &body, exchange.public_key()?)
}

/// The pairing links of the phones.
struct PhonePairing<'a>(&'a Broker);

impl Pairing for PhonePairing<'_> {
    fn texts(&self) -> &'static Texts {
        &TEXTS
    }

    fn is_live(&self, token: &str) -> bool {
        self.0.mobile.issued(token)
    }

    fn prompt(&self, token: &str) -> Option<String> {
        let view = self.0.mobile.pairing_view(token)?;
        let items = |values: &mut dyn Iterator<Item = &str>| -> String {
            values.map(|value| format!("<li>{}</li>", escape(value))).collect()
        };
        let size = if code::is_short(&view.code) { "" } else { " is-long" };
        Some(format!(
            "<p>Pair only your own phone with the official AKDBX app. Check that AKDBX on the phone shows this code:</p>\
             <p class=\"pairing-code{size}\">{}</p>\
             <p class=\"permission-heading\">This phone can</p><ul class=\"permission-list\">{}</ul>\
             <p class=\"permission-heading\">On</p><ul class=\"permission-list\">{}</ul>",
            escape(&view.code),
            items(&mut view.rights.iter().copied()),
            items(&mut view.scope.iter().map(String::as_str)),
        ))
    }

    fn approve(&self, token: &str) -> Approved {
        self.0.mobile.approve(self.0, token)
    }
}

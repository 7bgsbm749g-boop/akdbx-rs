//! The private web pages of the broker: unlock, save, approve and set up.
//!
//! An agent only ever holds the address of a page. What the user types there goes to the broker and nowhere else:
//! no answer, error or log line repeats it. The pages are served on a Unix socket behind Tailscale Serve, or over
//! HTTPS on the loopback address ([`crate::local_https`]).

mod approvals;
mod connection;
pub(crate) mod credentials;
mod exchange;
mod fill_approvals;
pub(crate) mod form;
mod import;
pub(crate) mod key_fields;
#[cfg(unix)]
mod listener;
pub(crate) mod pairing;
pub(crate) mod portal;
mod quick;
mod request;
mod response;
mod save;
mod server;
mod sms;
#[cfg(all(test, target_os = "linux"))]
mod tests;
mod unlock;

pub use connection::{
    CONNECTION_TIMEOUT, Connection, ConnectionHandler, MAX_CONNECTIONS, REQUEST_IO_TIMEOUT,
};
pub(crate) use connection::{Deadline, Gate, end_connection};
pub use credentials::{Opener, open_vault};
pub use exchange::Exchange;
pub use form::{Form, Malformed, Part};
pub use import::serve_capture_connection;
#[cfg(unix)]
pub use listener::UnixPageServer;
pub use request::Request;
pub use response::{JSON, Response};
pub(crate) use server::other_page;
#[cfg(unix)]
pub use server::start_unlock_server;
pub use server::{LocalPage, start_local_unlock_server};

use crate::broker::Broker;
use crate::broker_identity::Identity;
use crate::broker_name::CodenameStore;
use crate::hardware_key;
use std::sync::Arc;

/// The pages of components that connect other clients, for example a browser extension or a phone.
///
/// Each check here runs without the vault lock.
pub trait Routes: Send + Sync {
    /// Whether this component answers GET and POST requests for the path.
    fn serves(&self, _path: &str) -> bool {
        false
    }

    /// Answer a request for one of its paths. `None` closes the connection without an answer, for a request whose
    /// time is over.
    fn answer(&self, _exchange: &mut Exchange<'_>) -> Option<Response> {
        None
    }

    /// Whether the component made this token for the path and it still works. Only then the reply to a form is kept
    /// for a page that loses it.
    fn issued(&self, _path: &str, _token: &str) -> bool {
        false
    }

    /// The identity that signs for the origin of the pages.
    fn identity(&self) -> Option<Arc<Identity>> {
        None
    }
}

/// No pages of other components.
pub struct NoRoutes;

impl Routes for NoRoutes {}

/// The pages of several components. The first one that serves a path answers it.
pub struct AllRoutes(pub Vec<Arc<dyn Routes>>);

impl Routes for AllRoutes {
    fn serves(&self, path: &str) -> bool {
        self.0.iter().any(|routes| routes.serves(path))
    }

    fn answer(&self, exchange: &mut Exchange<'_>) -> Option<Response> {
        let path = exchange.request.path();
        self.0.iter().find(|routes| routes.serves(path))?.answer(exchange)
    }

    fn issued(&self, path: &str, token: &str) -> bool {
        self.0.iter().any(|routes| routes.issued(path, token))
    }

    fn identity(&self) -> Option<Arc<Identity>> {
        self.0.iter().find_map(|routes| routes.identity())
    }
}

/// What the pages use besides the broker.
pub struct Parts {
    pub opener: Opener,
    /// Whether a hardware key of this computer can answer.
    pub hardware_key: Box<dyn Fn() -> bool + Send + Sync>,
    /// The name of this broker, for the text of the pages.
    pub names: CodenameStore,
    pub routes: Arc<dyn Routes>,
}

impl Default for Parts {
    fn default() -> Self {
        Parts {
            opener: Box::new(open_vault),
            hardware_key: Box::new(hardware_key::available),
            names: CodenameStore::of_account(),
            routes: Arc::new(NoRoutes),
        }
    }
}

/// The pages of one broker at one address.
pub struct Site {
    pub broker: Arc<Broker>,
    /// The origin of a listener that ends TLS itself. `None` for the socket behind Tailscale Serve.
    pub local_origin: Option<String>,
    pub parts: Arc<Parts>,
}

impl Site {
    pub fn display_name(&self) -> String {
        self.parts.names.display_name()
    }

    /// A page that a valid link opened. It names the broker.
    pub fn named_page(&self, status: u16, title: &str, body: &str) -> Response {
        Response::html(status, portal::render(title, body, Some(&self.display_name())))
    }
}

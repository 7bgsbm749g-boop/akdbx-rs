//! One request with its connection, as the handlers of the pages see it.

use super::Site;
use super::form::Bytes;
use super::request::{Buffered, Request};
use super::response::Response;
use crate::broker::Broker;
use crate::broker::link::UnlockLink;
use crate::page_results;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Once a whole form is in, the rest is the broker's own work (the key check, a vault save), which can take longer
/// on a busy computer.
const WORK_TIMEOUT: Duration = Duration::from_secs(120);

pub struct Exchange<'a> {
    pub site: &'a Site,
    pub broker: &'a Arc<Broker>,
    pub link: &'a UnlockLink,
    pub request: &'a Request,
    pub(super) stream: Buffered<'a>,
    /// The form whose reply is kept for a page that loses it.
    pub(super) kept: Option<Arc<page_results::Request>>,
}

impl Exchange<'_> {
    pub fn is_get(&self) -> bool {
        self.request.method == "GET"
    }

    pub fn is_post(&self) -> bool {
        self.request.method == "POST"
    }

    /// The token in the address of the page.
    pub fn token(&self) -> String {
        self.request.query_value("token")
    }

    /// Who asks, or `None` for a caller that gets no page.
    ///
    /// A listener that ends TLS itself accepts only its own origin, and never an identity that the caller names. The
    /// other one is a socket that only Tailscale Serve and the user can reach, and trusts the login header there.
    pub fn identity(&self) -> Option<String> {
        if let Some(origin) = &self.site.local_origin {
            let host = origin.strip_prefix("https://").unwrap_or_default();
            let is_own = self.request.headers("Host") == [host]
                && matches!(self.request.headers("Origin")[..], [] | [_])
                && self.request.headers("Origin").iter().all(|sender| sender == origin);
            return is_own.then(|| "local user".to_owned());
        }
        let login = self.request.header("Tailscale-User-Login");
        (!login.is_empty()).then(|| login.to_owned())
    }

    /// The one `Origin` header, or the first of several.
    pub fn origin(&self) -> Option<&str> {
        self.request.headers("Origin").first().copied()
    }

    pub fn expired(&self) -> bool {
        self.stream.connection.expired()
    }

    pub fn extend(&self, time: Duration) {
        self.stream.connection.extend(time);
    }

    /// The public key (DER) of the certificate that this connection uses.
    pub fn public_key(&self) -> Option<&[u8]> {
        self.stream.connection.public_key()
    }

    pub fn peer_uid(&self) -> Option<u32> {
        self.stream.connection.peer_uid()
    }

    /// Read a form. An error is a connection that failed, and a shorter form one that did not arrive whole.
    ///
    /// The deadline of the connection stops a peer that sends slowly. After the whole form is in, the broker's work
    /// gets its own time: a deadline that ended it would close the connection after a save, and the page could not
    /// show the result.
    pub fn read_body(&mut self, length: usize) -> io::Result<Bytes> {
        let mut data = Zeroizing::new(vec![0; length]);
        let mut size = 0;
        let result = loop {
            if size == length {
                break Ok(());
            }
            match self.stream.read(&mut data[size..]) {
                Ok(0) => break Ok(()),
                Ok(count) => size += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        if size == length {
            self.extend(WORK_TIMEOUT);
        } else if let Some(kept) = &self.kept {
            // No work runs for this form.
            self.link.results.cut(kept);
        }
        data.truncate(size);
        result.map(|()| data)
    }

    /// Read a whole form with a length from 1 to `limit`.
    pub fn read_form(&mut self, limit: usize) -> Option<Bytes> {
        let length = usize::try_from(self.request.content_length()?).ok()?;
        if !(1..=limit).contains(&length) {
            return None;
        }
        self.read_body(length).ok().filter(|data| data.len() == length)
    }

    /// Answer the request. The reply is kept before it is written, so that a page whose connection closed can still
    /// ask for it.
    pub(super) fn send(&mut self, response: &Response) {
        if let Some(kept) = &self.kept {
            self.link.results.record(kept, response.status, response.content_type(), &response.body);
        }
        response.send(self.request, &mut *self.stream.connection);
    }
}

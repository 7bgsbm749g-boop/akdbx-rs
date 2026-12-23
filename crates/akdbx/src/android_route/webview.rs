//! Pages of a web view inside an app, over the DevTools sockets of that app.

use super::adb::Request;
use super::answers::Context;
use super::devtools::{self, Page, PageConnection};
use super::pins::{AndroidTargets, DeviceLink};
use super::{AppProof, MALFORMED, Result, refuse};
use crate::json::{self, Value, json};
use crate::site_url::Origin;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const MAX_SOCKETS: usize = 8;

const UNFOCUSED: &str = "this app's web view has a debugging connection, but akdbx read no focused HTTPS page in it; \
                         tap a field of the sign-in page, then try again (a page that is not HTTPS cannot be filled)";
pub(super) const SEVERAL_PAGES: &str = "this app shows more than one focused web page in its debugging connection; run \"akdbx android inspect --device \
     NAME\" to list them, then pin with --page from the page whose site is the sign-in";
pub(super) const SEVERAL_PAGES_NOTE: &str = "this app shows more than one focused web page; each is listed under \"pages\" with its site; run \"akdbx android \
     inspect --device NAME --page PAGE\" for the sign-in page's fields, then pin with --page";
const TOO_MANY_PAGES: &str = "too many web pages open in this app to choose from; close some and try again";
/// The app controls its own web view (it can load any page under any address and read its fields), so a page's
/// address proves the app only when the site's Digital Asset Links name this app and signing certificate.
pub const WEBVIEW_NOT_LINKED: &str = "the page's site does not name this app in its Digital Asset Links, and an app controls its own web view: it fills \
     only a login the user approved for this app; check android_app_approvals in \"akdbx search\" for this login, \
     package and signer first. If missing, use \"akdbx android approve-app\"";
const DEBUGGABLE: &str = "this app's web view has a debugging connection, so its page's site is checked: pin the page \
                          fields by the selectors from android inspect";

/// How much a scan of an app's pages may take.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    /// The time to attach to the pages of all sockets.
    pub attach: Duration,
    /// An app's web view is a sign-in, not a tab farm: a handful of focused HTTPS pages at most.
    pub pages: usize,
    /// The bytes of a page list. One reply must fit the broker's message limit of 64 KiB whatever the length of the
    /// origins.
    pub reply: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { attach: devtools::TAB_ATTACH_BUDGET, pages: 32, reply: 48 * 1024 }
    }
}

/// A focused HTTPS page that could be filled.
pub(super) struct Candidate {
    pub page: Page,
    pub origin: Origin,
    pub key: String,
    /// The connection that shows it.
    connection: usize,
}

/// A page with the connection that stays open for its fields.
pub(super) struct OpenPage {
    pub connection: Box<dyn PageConnection>,
    pub page: Page,
    pub origin: Origin,
    /// The focused app, as the helper named it with the sockets.
    pub context: Context,
}

/// What `android inspect` finds in an app's web views.
pub(super) enum Shown {
    Single(Box<OpenPage>),
    /// Several pages: only each one's key and origin. The operator reads one page's fields next, so the reply stays
    /// small and one unreadable page cannot hide the others.
    Several(Vec<Value>),
}

struct Scan {
    context: Context,
    has_sockets: bool,
    connections: Vec<Box<dyn PageConnection>>,
    candidates: Vec<Candidate>,
}

impl Scan {
    /// Keep one page; the connections without it close.
    fn open(mut self, index: usize) -> OpenPage {
        let Candidate { page, origin, connection, .. } = self.candidates.swap_remove(index);
        OpenPage { connection: self.connections.swap_remove(connection), page, origin, context: self.context }
    }
}

/// A stable ID for one page that cannot be forged: the socket and target together.
///
/// The target ID alone is unique only within one DevTools endpoint; the socket name makes the key unique across an
/// app's sockets. The broker computes it, so a page script cannot change it. It survives navigation, as the target
/// ID does.
pub(super) fn page_key(socket: &str, target: &str) -> String {
    let digest = Sha256::new().chain_update(socket).chain_update([0]).chain_update(target).finalize();
    crate::versions::hex(&digest[..8])
}

pub(super) fn is_page_key(value: &Value) -> bool {
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    value.as_str().is_some_and(|text| text.len() == 16 && text.bytes().all(hex))
}

impl AndroidTargets {
    /// Open every DevTools socket of the focused app and gather its focused HTTPS pages.
    ///
    /// The helper's answer names the focused app again, which must be the one that the caller saw.
    fn scan(&self, link: &dyn DeviceLink, context: &Context) -> Result<Scan> {
        let answer =
            link.helper(&Request::new(json!({"op": "webviews"})), true, super::HELPER_TIMEOUT, None)?;
        let fresh = Context::of(&answer)?;
        if !fresh.same_app(context) {
            return refuse("the focused app changed; inspect again");
        }
        let sockets = answer.get("sockets").and_then(Value::as_array);
        let sockets = sockets.filter(|sockets| sockets.len() <= MAX_SOCKETS).ok_or(MALFORMED)?;
        let mut scan = Scan {
            context: fresh,
            has_sockets: !sockets.is_empty(),
            connections: Vec::new(),
            candidates: Vec::new(),
        };
        let mut incomplete = false;
        let until = Instant::now() + self.limits.attach;
        for socket in sockets {
            let name = socket.as_str().filter(|name| devtools::is_webview_socket(name)).ok_or(MALFORMED)?;
            let Ok(mut connection) = link.devtools(name) else {
                incomplete = true;
                continue;
            };
            let shown = devtools::shown_pages(&mut *connection, context.address_bar.as_deref(), until);
            let index = scan.connections.len();
            scan.connections.push(connection);
            let Ok(pages) = shown else {
                incomplete = true;
                continue;
            };
            // A page that is not HTTPS, such as `about:blank`, cannot be filled, so it does not block another one.
            for page in pages.into_iter().filter(|page| page.secure) {
                if let Some(origin) = super::origin_of(&page.url) {
                    let key = page_key(name, &page.id);
                    scan.candidates.push(Candidate { page, origin, key, connection: index });
                }
            }
        }
        if incomplete || Instant::now() >= until {
            // A missing page could make the choice look unambiguous.
            return refuse("could not scan every web page of this app; close some tabs and try again");
        }
        if scan.candidates.len() > self.limits.pages {
            return refuse(TOO_MANY_PAGES);
        }
        Ok(scan)
    }

    /// The one focused page, or the one that `key` names; `None` without a debugging socket.
    ///
    /// A web view's document has the focus only after a tap in it, so a socket without a focused page refuses.
    pub(super) fn webview_page(
        &self,
        link: &dyn DeviceLink,
        context: &Context,
        key: Option<&str>,
    ) -> Result<Option<OpenPage>> {
        let scan = self.scan(link, context)?;
        if !scan.has_sockets {
            return Ok(None);
        }
        let index = match key {
            Some(key) => {
                let mut matches = scan.candidates.iter().enumerate().filter(|(_, page)| page.key == key);
                match (matches.next(), matches.next()) {
                    (Some((index, _)), None) => index,
                    _ => return refuse("page from android inspect is gone or not shown; inspect again"),
                }
            }
            None => match scan.candidates.len() {
                0 => return refuse(UNFOCUSED),
                1 => 0,
                _ => return refuse(SEVERAL_PAGES),
            },
        };
        Ok(Some(scan.open(index)))
    }

    /// The focused pages for `android inspect`; `None` without a debugging socket.
    pub(super) fn webview_shown(&self, link: &dyn DeviceLink, context: &Context) -> Result<Option<Shown>> {
        let scan = self.scan(link, context)?;
        if !scan.has_sockets {
            return Ok(None);
        }
        match scan.candidates.len() {
            0 => return refuse(UNFOCUSED),
            1 => return Ok(Some(Shown::Single(Box::new(scan.open(0))))),
            _ => {}
        }
        let page = |page: &Candidate| json!({"page": page.key, "origin": page.origin.to_string()});
        let pages: Vec<_> = scan.candidates.iter().map(page).collect();
        if json::spaced(&json!(pages)).len() > self.limits.reply {
            // Refuse rather than drop a page that the operator may need.
            return refuse(TOO_MANY_PAGES);
        }
        Ok(Some(Shown::Several(pages)))
    }

    /// Whether the page's site names the focused app and its signer.
    pub(super) fn app_proof(&self, origin: &Origin, context: &Context) -> AppProof {
        let allowed =
            super::asset_link_allows(origin, &context.package, &context.signer, &*self.services.fetch);
        if allowed { AppProof::AssetLinks } else { AppProof::Approval }
    }

    /// Refuse a web view whose page's site can be read: then the page route decides.
    pub(super) fn refuse_readable_webview(&self, link: &dyn DeviceLink, context: &Context) -> Result<()> {
        match self.webview_page(link, context, None)? {
            Some(_) => refuse(DEBUGGABLE),
            None => Ok(()),
        }
    }
}

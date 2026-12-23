//! What the browser reports about a tab and its frames, and where a value may go.
//!
//! The browser reports the frame chain, never the page. The policies are those of the debugging route: a login needs
//! the exact origin of the credential in a chain of one site; a card goes only to a frame of the merchant's own site
//! or of a listed processor; addresses and verification codes go only to frames of the top origin.

use super::refusals::{ExtensionError, REFUSED, Result, require};
use crate::card_processor::{
    CheckoutKind, address_allowed, frame_kind, https_origin as processor_origin, relation_reason, secure_url,
};
use crate::json::{Object, Value};
use crate::page_url::LIMIT;
use crate::public_suffix::registrable_domain;
use crate::site_url::{Origin, https_origin};
use crate::target_error::TargetError;
use std::collections::BTreeSet;

pub const MAX_CHAIN: usize = 9;

/// A text of 1 to `limit` characters.
pub(super) fn text(value: Option<&Value>, limit: usize) -> Option<&str> {
    value?.as_str().filter(|text| !text.is_empty() && text.chars().count() <= limit)
}

pub(super) fn is_document_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(super) fn document_id(value: Option<&Value>) -> Option<&str> {
    value?.as_str().filter(|id| is_document_id(id))
}

pub(crate) fn is_pin_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn has_other_keys(object: &Object, keys: &[&str]) -> bool {
    object.keys().any(|key| !keys.contains(&key.as_str()))
}

/// The exact HTTPS origin of a document address that the browser reported.
pub fn document_origin(url: &str) -> Result<Origin> {
    https_origin(url).map_err(|_| REFUSED)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub document_id: String,
    /// The address, or only the origin when the browser gave a digest of the full address.
    pub url: String,
}

/// The documents from the top page to the field, as the browser reported them.
#[derive(Debug, Clone, PartialEq)]
pub struct Chain {
    hops: Vec<Hop>,
    /// The same chain in the form of the message, for the facts that a sealed value names.
    pub value: Value,
}

impl Chain {
    #[cfg(test)]
    pub fn of(urls: &[&str]) -> Chain {
        let hops: Vec<Hop> = urls
            .iter()
            .enumerate()
            .map(|(place, url)| Hop { document_id: format!("D{place}"), url: (*url).to_owned() })
            .collect();
        let value = hops
            .iter()
            .map(|hop| crate::json::json!({"document_id": hop.document_id, "url": hop.url}))
            .collect();
        Chain { hops, value }
    }

    /// The number of documents, at least one.
    pub fn depth(&self) -> usize {
        self.hops.len()
    }

    pub fn top(&self) -> &Hop {
        &self.hops[0]
    }

    pub fn field(&self) -> &Hop {
        &self.hops[self.hops.len() - 1]
    }

    fn above(&self) -> &[Hop] {
        &self.hops[..self.hops.len() - 1]
    }
}

/// The tab, the document and the chain of one request, checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub tab_id: i64,
    pub document_id: String,
    pub chain: Chain,
}

/// The place that a chain starts from, as the request names it.
pub(super) struct Place<'a> {
    pub tab_id: Option<&'a Value>,
    pub document_id: Option<&'a Value>,
    pub top_url: Option<&'a Value>,
    pub chain: Option<&'a Value>,
}

impl<'a> Place<'a> {
    pub fn of(message: &'a Object) -> Self {
        Place {
            tab_id: message.get("tab_id"),
            document_id: message.get("document_id"),
            top_url: message.get("top_url"),
            chain: message.get("chain"),
        }
    }
}

fn hop(value: &Value, digest: bool) -> Option<Hop> {
    let object = value.as_object()?;
    if digest && object.contains_key("url_sha256") {
        let url = object.get("url")?.as_str().filter(|url| !url.is_empty())?;
        let digest = object.get("url_sha256")?.as_str()?;
        let hex = digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex || object.len() != 3 || processor_origin(url, LIMIT).as_deref() != Some(url) {
            return None;
        }
    } else if object.len() != 2 {
        return None;
    }
    Some(Hop {
        document_id: document_id(object.get("document_id"))?.to_owned(),
        url: text(object.get("url"), LIMIT)?.to_owned(),
    })
}

/// Check the facts of a tab. With `discover` the last frame may give its origin and the digest of its address.
pub(super) fn facts(place: &Place<'_>, discover: bool) -> Result<Facts> {
    let read = || {
        let tab_id = place.tab_id?.as_i64().filter(|tab| (0..1 << 31).contains(tab))?;
        let document = document_id(place.document_id)?;
        let top_url = text(place.top_url, LIMIT)?;
        let value = place.chain?;
        let items = value.as_array().filter(|items| (1..=MAX_CHAIN).contains(&items.len()))?;
        let last = items.len() - 1;
        let hops: Vec<Hop> = items
            .iter()
            .enumerate()
            .map(|(place, item)| hop(item, discover && place > 0 && place == last))
            .collect::<Option<_>>()?;
        let ids: BTreeSet<&str> = hops.iter().map(|hop| hop.document_id.as_str()).collect();
        if hops[0].url != top_url || hops[last].document_id != document || ids.len() != hops.len() {
            return None;
        }
        let chain = Chain { hops, value: value.clone() };
        Some(Facts { tab_id, document_id: document.to_owned(), chain })
    };
    read().ok_or(REFUSED)
}

// ----- frame policies -----

/// The origin of the last document, when every document is HTTPS and of one site. Hosts without a registrable
/// domain, such as addresses, need one exact origin.
pub(super) fn same_site_origin<'a>(urls: impl Iterator<Item = &'a str>) -> Result<Origin> {
    let mut origins = urls.map(document_origin).collect::<Result<Vec<_>>>()?;
    if origins.len() > 1 {
        let sites: BTreeSet<_> = origins.iter().map(|origin| registrable_domain(&origin.host)).collect();
        if sites.contains(&None) {
            require(origins.iter().all(|origin| *origin == origins[0]))?;
        } else {
            // A hostile top page around a real login frame, or the reverse.
            require(sites.len() == 1)?;
        }
    }
    origins.pop().ok_or(REFUSED)
}

/// The origin of the field's document in a chain where a login may go.
pub fn login_origin(chain: &Chain) -> Result<Origin> {
    same_site_origin(chain.hops.iter().map(|hop| hop.url.as_str()))
}

pub(super) fn secure(url: &str) -> Result<(String, u16)> {
    secure_url(url).map_err(|_| REFUSED)
}

fn one_origin_above(chain: &Chain) -> Result<()> {
    let top = secure(&chain.top().url)?;
    for hop in chain.above() {
        require(secure(&hop.url)? == top)?;
    }
    Ok(())
}

/// One rule for card frames, on pins and in the popup. Every frame above the card frame has the top page's origin,
/// and the card frame is of the top page's site or of a processor.
pub fn card_route(chain: &Chain, approved: &[String]) -> Result<()> {
    one_origin_above(chain)?;
    require(frame_kind(&chain.top().url, &chain.field().url, approved).is_some())
}

/// Only a trusted payment frame directly below frames of the top origin.
pub fn address_route(chain: &Chain, approved: &[String]) -> Result<()> {
    one_origin_above(chain)?;
    require(address_allowed(&chain.top().url, &chain.field().url, approved))
}

pub fn identity_route(chain: &Chain) -> Result<()> {
    one_origin_above(chain)?;
    require(secure(&chain.field().url)? == secure(&chain.top().url)?)
}

/// The named reason for a chain that `card_route` or `identity_route` refused, or `None`.
pub fn route_reason(kind: CheckoutKind, chain: &Chain, approved: &[String]) -> Option<&'static str> {
    let find = || -> std::result::Result<Option<&'static str>, TargetError> {
        let top = secure_url(&chain.top().url)?;
        for hop in chain.above() {
            if secure_url(&hop.url)? != top {
                return Ok(Some("frame-cross-site"));
            }
        }
        secure_url(&chain.field().url)?;
        Ok(relation_reason(kind, frame_kind(&chain.top().url, &chain.field().url, approved)))
    };
    find().unwrap_or_else(TargetError::reason)
}

/// Whether the source origin of a card frame's element is on the site of that frame.
///
/// A hosted card page can move inside its frame to another host of the same registrable domain. The exact origin of
/// the frame always passes; any other one passes only on that domain.
pub fn owner_on_site(owner_origin: &str, frame_url: &str) -> bool {
    let (Ok(owner), Ok(frame)) = (document_origin(owner_origin), document_origin(frame_url)) else {
        return false;
    };
    if owner.to_string() != owner_origin {
        return false;
    }
    if owner == frame {
        return true;
    }
    let site = registrable_domain(&owner.host);
    site.is_some() && site == registrable_domain(&frame.host)
}

impl From<ExtensionError> for TargetError {
    fn from(error: ExtensionError) -> Self {
        match error {
            ExtensionError::Page(reason) => TargetError::named(Some(reason)),
            _ => TargetError::Unavailable,
        }
    }
}

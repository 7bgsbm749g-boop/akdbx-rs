//! A strict reader for the DER of a key attestation. The certificate libraries do not know this extension.

use super::{Refused, Result, refuse};
use std::collections::BTreeMap;

const STRUCTURE: &str = "the attestation has an unexpected structure";
const CUT: &str = "the attestation ends inside an element";
const CONTEXT: u8 = 0x80;
const LARGEST_TAG: u64 = 1 << 21;

/// The tag numbers of the universal class that an attestation uses.
pub struct Class;

impl Class {
    pub const BOOLEAN: u64 = 1;
    pub const INTEGER: u64 = 2;
    pub const OCTETS: u64 = 4;
    pub const ENUMERATED: u64 = 10;
    pub const SEQUENCE: u64 = 16;
    pub const SET: u64 = 17;
}

#[derive(Clone, Copy, Debug)]
pub struct Element<'a> {
    class: u8,
    constructed: bool,
    number: u64,
    content: &'a [u8],
}

/// An AuthorizationList by tag number.
pub type Authorizations<'a> = BTreeMap<u64, Element<'a>>;

impl<'a> Element<'a> {
    /// Read the first element; the rest of the data follows it.
    fn read(data: &'a [u8]) -> Result<(Self, &'a [u8])> {
        let mut rest = data.iter();
        let mut next = || rest.next().copied().ok_or(CUT);
        let first = next()?;
        let mut number = u64::from(first & 0x1f);
        if number == 0x1f {
            number = 0;
            loop {
                let byte = next()?;
                number = number << 7 | u64::from(byte & 0x7f);
                if byte & 0x80 == 0 {
                    break;
                }
                if number > LARGEST_TAG {
                    return refuse("the attestation has a tag that is too large");
                }
            }
        }
        let mut length = usize::from(next()?);
        if length & 0x80 != 0 {
            let size = length & 0x7f;
            if !(1..=4).contains(&size) {
                return refuse("the attestation has a length that is not DER");
            }
            length = 0;
            for _ in 0..size {
                length = length << 8 | usize::from(next()?);
            }
        }
        let (content, rest) = rest.as_slice().split_at_checked(length).ok_or(CUT)?;
        Ok((Element { class: first & 0xc0, constructed: first & 0x20 != 0, number, content }, rest))
    }

    /// The content of a universal element with this tag number.
    fn value(&self, number: u64) -> Result<&'a [u8]> {
        let constructed = matches!(number, Class::SEQUENCE | Class::SET);
        if self.class != 0 || self.number != number || self.constructed != constructed {
            return refuse(STRUCTURE);
        }
        Ok(self.content)
    }

    pub fn sequence(&self) -> Result<&'a [u8]> {
        self.value(Class::SEQUENCE)
    }

    pub fn set(&self) -> Result<&'a [u8]> {
        self.value(Class::SET)
    }

    pub fn octets(&self) -> Result<&'a [u8]> {
        self.value(Class::OCTETS)
    }

    pub fn boolean(&self) -> Result<&'a [u8]> {
        self.value(Class::BOOLEAN)
    }

    /// The bytes of a number: big-endian two's complement, at least one.
    pub fn number(&self, kind: u64) -> Result<&'a [u8]> {
        let content = self.value(kind)?;
        if content.is_empty() { refuse("the attestation has an empty number") } else { Ok(content) }
    }

    /// A number; one that does not fit becomes the nearest one that does.
    fn int(&self, kind: u64) -> Result<i64> {
        let content = self.number(kind)?;
        let negative = content[0] & 0x80 != 0;
        let (fill, limit) = if negative { (0xff, i64::MIN) } else { (0, i64::MAX) };
        let (extra, last) = content.split_at(content.len().saturating_sub(8));
        let mut bytes = [fill; 8];
        bytes[8 - last.len()..].copy_from_slice(last);
        let value = i64::from_be_bytes(bytes);
        let fits = extra.iter().all(|byte| *byte == fill) && (value < 0) == negative;
        Ok(if fits { value } else { limit })
    }

    pub fn integer(&self) -> Result<i64> {
        self.int(Class::INTEGER)
    }

    pub fn enumerated(&self) -> Result<i64> {
        self.int(Class::ENUMERATED)
    }
}

pub fn items(mut data: &[u8]) -> Result<Vec<Element<'_>>> {
    let mut items = Vec::new();
    while !data.is_empty() {
        let (item, rest) = Element::read(data)?;
        items.push(item);
        data = rest;
    }
    Ok(items)
}

/// The elements of a structure that has exactly `N`.
pub fn exactly<const N: usize>(data: &[u8]) -> Result<[Element<'_>; N]> {
    items(data)?.try_into().map_err(|_| Refused::UNREADABLE)
}

/// The one element that fills the data.
pub fn one(data: &[u8]) -> Result<Element<'_>> {
    match items(data)?[..] {
        [item] => Ok(item),
        _ => refuse(STRUCTURE),
    }
}

/// An AuthorizationList: each tag once, explicitly tagged in the context class.
pub fn authorizations(data: &[u8]) -> Result<Authorizations<'_>> {
    let mut found = BTreeMap::new();
    for item in items(data)? {
        if item.class != CONTEXT || !item.constructed || found.contains_key(&item.number) {
            return refuse("the attestation has an unexpected authorization list");
        }
        found.insert(item.number, one(item.content)?);
    }
    Ok(found)
}

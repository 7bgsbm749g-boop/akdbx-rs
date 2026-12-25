//! The parser of the tree.

use super::{
    Attribute, Document, List, Name, NodeId, NodeKind, Text, XML_SPACE, XmlError, index, valid_text,
};

pub(super) const MAX_DEPTH: usize = 256;

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

impl Document {
    /// Parse a document and drop the whitespace between elements, as libxml2 does with
    /// `remove_blank_text`. Whitespace that is the whole text of an element stays.
    pub fn parse(data: &[u8]) -> Result<Document, XmlError> {
        let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
        let text = std::str::from_utf8(data).map_err(|_| XmlError("the XML is not UTF-8"))?;
        Parser::new(text, false, false)?.run()
    }

    /// Parse a document that is not a vault: all whitespace stays, and names can have a namespace prefix. A
    /// namespace declaration is an attribute like the others; the caller gives the prefixes their meaning.
    /// The text is decoded already, so an encoding in its declaration has no meaning.
    pub fn parse_exact(text: &str) -> Result<Document, XmlError> {
        Parser::new(text, true, true)?.run()
    }

    /// Parse a document that may use namespaces. A name keeps its prefix, and a declaration stays an
    /// attribute: the caller decides what they mean. The text has no XML declaration.
    pub fn parse_with_namespaces(text: &str) -> Result<Document, XmlError> {
        Parser::new(text, false, true)?.run()
    }
}

struct Parser<'a> {
    data: &'a str,
    at: usize,
    document: Document,
    /// The children so far of all open elements. The ones of the last open element are at the end.
    children: Vec<NodeId>,
    /// Keep all whitespace.
    exact: bool,
    namespaces: bool,
}

struct Open {
    node: NodeId,
    /// `xml:space="preserve"` is in force.
    preserve: bool,
    /// The place of the first child in the children of the parser.
    first: usize,
}

/// What a byte can mean in text. Each value is one bit, so one number says what a text has.
mod class {
    pub const PLAIN: u8 = 1;
    /// A reference, or an end of a line that has to be changed.
    pub const CHANGED: u8 = 2;
    /// Maybe a part of the end of a CDATA section.
    pub const BRACKET: u8 = 4;
    pub const MARKUP: u8 = 8;

    pub const TEXT: [u8; 256] = {
        let mut table = [PLAIN; 256];
        (table[b' ' as usize], table[b'\t' as usize], table[b'\n' as usize]) = (0, 0, 0);
        table[b'\r' as usize] = CHANGED;
        table[b'&' as usize] = PLAIN | CHANGED;
        table[b']' as usize] = PLAIN | BRACKET;
        table[b'<' as usize] = MARKUP;
        table
    };
    /// True for the ASCII characters of a name.
    pub const NAME: [bool; 256] = {
        let mut table = [false; 256];
        let mut byte = 0;
        while byte < 128 {
            table[byte] =
                (byte as u8).is_ascii_alphanumeric() || matches!(byte as u8, b'_' | b'-' | b'.' | b':');
            byte += 1;
        }
        table
    };
}

impl<'a> Parser<'a> {
    fn new(data: &'a str, exact: bool, namespaces: bool) -> Result<Parser<'a>, XmlError> {
        // Every place in the tree is smaller than the text that it comes from.
        if u32::try_from(data.len()).is_err() {
            return Err(XmlError("the XML is too large"));
        }
        if !valid_text(data) {
            return Err(XmlError("the XML has a forbidden character"));
        }
        let mut document = Document::empty();
        // Most elements have a start and an end tag, and more than 16 letters in all. This is only a guess, so it can fail.
        let tags = |part: &[u8]| usize::from(part.iter().map(|byte| u8::from(*byte == b'<')).sum::<u8>());
        let nodes = data.as_bytes().chunks(128).map(tags).sum::<usize>() / 2;
        let nodes = nodes.min(data.len() / 16);
        let _ = document.nodes.try_reserve(nodes);
        let _ = document.children.try_reserve(nodes);
        Ok(Parser { data, at: 0, document, children: Vec::new(), exact, namespaces })
    }

    fn rest(&self) -> &'a str {
        &self.data[self.at..]
    }

    fn peek(&self) -> Option<u8> {
        self.data.as_bytes().get(self.at).copied()
    }

    fn skip_blanks(&mut self) -> bool {
        let start = self.at;
        while self.peek().is_some_and(blank) {
            self.at += 1;
        }
        self.at > start
    }

    fn take_until(&mut self, end: &str, error: &'static str) -> Result<&'a str, XmlError> {
        let length = self.rest().find(end).ok_or(XmlError(error))?;
        let found = &self.rest()[..length];
        self.at += length + end.len();
        Ok(found)
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let bytes = rest.as_bytes();
        let mut length = bytes.iter().position(|byte| !class::NAME[*byte as usize]).unwrap_or(rest.len());
        if bytes.get(length).is_some_and(|byte| !byte.is_ascii()) {
            length = rest
                .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '\u{B7}')))
                .unwrap_or(rest.len());
        }
        let name = &rest[..length];
        if !name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            return Err(XmlError("the XML has an invalid name"));
        }
        // Only the built-in `xml:` prefix has a meaning here. A vault with another namespace is
        // refused, because a copy of a part of it could lose the declaration.
        let prefixed = name == "xmlns" || name.contains(':') && !name.starts_with("xml:");
        if prefixed && !self.namespaces {
            return Err(XmlError("the XML uses a namespace"));
        }
        self.at += length;
        Ok(name)
    }

    /// Put a new node below the last open element.
    fn place(&mut self, open: &[Open], kind: NodeKind) -> NodeId {
        let node = self.document.push(kind);
        if let Some(parent) = open.last() {
            self.document.node_mut(node).parent = Some(parent.node);
            self.children.push(node);
        }
        node
    }

    fn run(mut self) -> Result<Document, XmlError> {
        if self.rest().starts_with("<?xml") && self.data.as_bytes().get(5).copied().is_some_and(blank) {
            let declaration = self.take_until("?>", "the XML declaration has no end")?;
            if self.exact && !valid_declaration(&declaration[5..]) {
                return Err(XmlError("the XML declaration is invalid"));
            }
            if let Some((_, encoding)) = declaration.split_once("encoding") {
                let encoding = encoding.trim_start_matches([' ', '\t', '\r', '\n', '=']);
                let name = encoding.get(1..).and_then(|value| value.split(['"', '\'']).next()).unwrap_or("");
                if !["utf-8", "utf8", "us-ascii", "ascii"]
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
                    && !self.exact
                {
                    return Err(XmlError("the XML has an unsupported encoding"));
                }
            }
        }
        let mut open: Vec<Open> = Vec::new();
        let mut root = None;
        loop {
            match open.last() {
                Some(parent) => self.characters(parent)?,
                None => {
                    self.skip_blanks();
                }
            }
            let rest = self.rest();
            if rest.is_empty() {
                break;
            } else if let Some(end) = rest.strip_prefix("</") {
                let closed = open.pop().ok_or(XmlError("the XML has an unexpected end tag"));
                let tag = closed.as_ref().map_or("", |closed| self.document.tag(closed.node));
                let plain =
                    !tag.is_empty() && end.strip_prefix(tag).is_some_and(|after| after.starts_with('>'));
                let length = tag.len();
                self.at += 2;
                if plain {
                    self.at += length;
                } else {
                    let name = self.name()?;
                    self.skip_blanks();
                    let closed = closed.as_ref().map_err(|error| *error)?;
                    if self.peek() != Some(b'>') || self.document.tag(closed.node) != name {
                        return Err(XmlError("the XML has a wrong end tag"));
                    }
                }
                self.at += 1;
                let closed = closed?;
                if self.children.len() > closed.first {
                    self.document.set_children(closed.node, &self.children[closed.first..]);
                    self.children.truncate(closed.first);
                }
            } else if rest.starts_with("<!--") {
                self.at += 4;
                let text = self.take_until("--", "a comment has no end")?;
                if self.peek() != Some(b'>') {
                    return Err(XmlError("a comment contains two hyphens"));
                }
                self.at += 1;
                if !open.is_empty() {
                    let node = self.place(&open, NodeKind::Comment);
                    let start = self.document.text.len();
                    self.document.text.push_lines(text);
                    self.document.node_mut(node).text = Some(self.document.text.since(start));
                }
            } else if rest.starts_with("<?") {
                self.at += 2;
                let target = self.name()?;
                if target.eq_ignore_ascii_case("xml") {
                    return Err(XmlError("the XML declaration is not at the start"));
                }
                let separated = self.rest().starts_with("?>") || self.peek().is_some_and(blank);
                if self.exact && (!separated || target.contains(':')) {
                    return Err(XmlError("the XML has an invalid processing instruction"));
                }
                let text = self.take_until("?>", "a processing instruction has no end")?;
                if !open.is_empty() {
                    let name = self.document.names.add(target);
                    let node = self.place(&open, NodeKind::Instruction(name));
                    let text = text.trim_start_matches([' ', '\t', '\r', '\n']);
                    if !text.is_empty() {
                        let start = self.document.text.len();
                        self.document.text.push_lines(text);
                        self.document.node_mut(node).text = Some(self.document.text.since(start));
                    }
                }
            } else if rest.starts_with('<') && !rest.starts_with("<!") {
                if root.is_some() && open.is_empty() {
                    return Err(XmlError("the XML has two root elements"));
                }
                if open.len() >= MAX_DEPTH {
                    return Err(XmlError("the XML is nested too deeply"));
                }
                self.at += 1;
                let (node, empty) = self.start_tag(&open)?;
                root.get_or_insert(node);
                if !empty {
                    let preserve = match self.document.attribute(node, XML_SPACE) {
                        Some(value) => value == "preserve",
                        None => open.last().is_some_and(|parent| parent.preserve),
                    };
                    let preserve = preserve || self.exact;
                    open.push(Open { node, preserve, first: self.children.len() });
                }
            } else {
                return Err(XmlError("the XML has unsupported markup"));
            }
        }
        if !open.is_empty() {
            return Err(XmlError("the XML ends inside an element"));
        }
        self.document.root = root.ok_or(XmlError("the XML has no element"))?;
        self.document.shrink();
        self.document.in_order = true;
        Ok(self.document)
    }

    fn start_tag(&mut self, open: &[Open]) -> Result<(NodeId, bool), XmlError> {
        let tag = self.name()?;
        let tag = self.document.names.add(tag);
        let node = self.place(open, NodeKind::Element(tag));
        let first = self.document.attributes.len();
        loop {
            let separated = self.skip_blanks();
            match self.peek() {
                Some(end @ (b'>' | b'/')) if end == b'>' || self.rest().starts_with("/>") => {
                    let count = self.document.attributes.len() - first;
                    if count > 0 {
                        let (start, length) = (index(first), index(count));
                        self.document.node_mut(node).attributes = List { start, length, room: length };
                    }
                    self.at += if end == b'>' { 1 } else { 2 };
                    return Ok((node, end == b'/'));
                }
                Some(_) if separated => {}
                _ => return Err(XmlError("the XML has an invalid tag")),
            }
            let name = self.name()?;
            self.skip_blanks();
            if self.peek() != Some(b'=') {
                return Err(XmlError("an attribute has no value"));
            }
            self.at += 1;
            self.skip_blanks();
            let quote = match self.peek() {
                Some(b'"') => "\"",
                Some(b'\'') => "'",
                _ => return Err(XmlError("an attribute value has no quotes")),
            };
            self.at += 1;
            let raw = self.take_until(quote, "an attribute value has no end")?;
            let name: Name = self.document.names.add(name);
            let known = &self.document.attributes[first..];
            if raw.contains('<') || known.iter().any(|attribute| attribute.name == name) {
                return Err(XmlError("the XML has an invalid attribute"));
            }
            let start = self.document.text.len();
            self.document.text.push_unescaped(raw, true)?;
            let value = self.document.text.since(start);
            self.document.attributes.push(Attribute { name, value });
        }
    }

    /// Text up to the next markup, with character references and CDATA sections resolved.
    fn characters(&mut self, parent: &Open) -> Result<(), XmlError> {
        let start = self.document.text.len();
        // Whitespace that was written as such, not as a reference or in a CDATA section.
        let mut only_blanks = true;
        loop {
            let rest = &self.data.as_bytes()[self.at..];
            let mut classes = 0;
            let is_markup = |byte: u8| {
                let class = class::TEXT[byte as usize];
                classes |= class;
                class == class::MARKUP
            };
            let length = rest.iter().copied().position(is_markup).unwrap_or(rest.len());
            if length > 0 {
                let raw = &self.data[self.at..self.at + length];
                if classes & class::BRACKET != 0 && raw.contains("]]>") {
                    return Err(XmlError("the XML text has a CDATA end"));
                }
                only_blanks &= classes & class::PLAIN == 0;
                if classes & class::CHANGED == 0 {
                    self.document.text.push(raw);
                } else {
                    self.document.text.push_unescaped(raw, false)?;
                }
                self.at += length;
            } else if let Some(section) = rest.strip_prefix(b"<![CDATA[") {
                let section = &self.data[self.data.len() - section.len()..];
                let length = section.find("]]>").ok_or(XmlError("a CDATA section has no end"))?;
                self.document.text.push_lines(&section[..length]);
                self.at += 9 + length + 3;
                only_blanks = false;
            } else {
                break;
            }
        }
        if self.document.text.len() == start {
            return Ok(());
        }
        let last = self.children[parent.first..].last().copied();
        if only_blanks && !parent.preserve {
            // Blanks are the text of an element only when it has nothing else. Mixed content keeps
            // its blanks too: they follow an element with text beside it.
            let leaf = last.is_none() && self.rest().starts_with("</");
            let mixed = last.is_some() && self.document.text(parent.node).is_some();
            if !leaf && !mixed {
                self.document.text.0.truncate(start);
                return Ok(());
            }
        }
        let value = Some(self.document.text.since(start));
        match last {
            Some(node) => self.document.node_mut(node).tail = value,
            None => self.document.node_mut(parent.node).text = value,
        }
        Ok(())
    }
}

/// True for a version, then maybe an encoding and `standalone`: each a name with a quoted value.
fn valid_declaration(text: &str) -> bool {
    let space = [' ', '\t', '\r', '\n'];
    let mut rest = text;
    let mut next = 0;
    while !rest.trim_start_matches(space).is_empty() {
        let part = rest.trim_start_matches(space);
        let Some((name, value)) = part.split_once('=') else { return false };
        let value = value.trim_start_matches(space);
        let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else { return false };
        let Some((value, after)) = value[1..].split_once(quote) else { return false };
        let known = ["version", "encoding", "standalone"];
        let Some(place) = known.iter().position(|known| *known == name.trim_end_matches(space)) else {
            return false;
        };
        let plain = value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        let good = match place {
            0 => plain,
            1 => plain && value.starts_with(|c: char| c.is_ascii_alphabetic()),
            _ => matches!(value, "yes" | "no"),
        };
        if !good || part.len() == rest.len() || place < next || next == 0 && place != 0 {
            return false;
        }
        next = place + 1;
        rest = after;
    }
    next > 0
}

impl Text {
    /// XML line ends: CR LF and CR are read as LF.
    fn push_lines(&mut self, text: &str) {
        for (number, line) in text.split('\r').enumerate() {
            if number > 0 && !line.starts_with('\n') {
                self.push("\n");
            }
            self.push(line);
        }
    }

    /// Text with its line ends as LF and its references resolved. Literal whitespace in an attribute becomes a space;
    /// a character reference stays.
    fn push_unescaped(&mut self, text: &str, attribute: bool) -> Result<(), XmlError> {
        let changed = |byte: u8| match byte {
            b'&' | b'\r' => true,
            b'\n' | b'\t' => attribute,
            _ => false,
        };
        let mut rest = text;
        while let Some(at) = rest.bytes().position(changed) {
            let (plain, special) = rest.split_at(at);
            self.push(plain);
            if let Some(reference) = special.strip_prefix('&') {
                let (name, after) =
                    reference.split_once(';').ok_or(XmlError("the XML has an invalid reference"))?;
                self.push_char(character(name).ok_or(XmlError("the XML has an unknown reference"))?);
                rest = after;
            } else {
                self.push(if attribute { " " } else { "\n" });
                rest = special.strip_prefix("\r\n").unwrap_or(&special[1..]);
            }
        }
        self.push(rest);
        Ok(())
    }
}

/// The character of a reference.
fn character(name: &str) -> Option<char> {
    let number = match name {
        "amp" => return Some('&'),
        "lt" => return Some('<'),
        "gt" => return Some('>'),
        "quot" => return Some('"'),
        "apos" => return Some('\''),
        _ => match name.strip_prefix("#x") {
            Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => u32::from_str_radix(hex, 16).ok()?,
            Some(_) => return None,
            None => {
                let digits = name.strip_prefix('#')?;
                digits.bytes().all(|b| b.is_ascii_digit()).then(|| digits.parse().ok())??
            }
        },
    };
    char::from_u32(number).filter(|c| valid_text(c.encode_utf8(&mut [0; 4])))
}

//! A small XML tree with the text and tail model of lxml.
//!
//! A vault holds elements that this program does not know. The tree keeps each of them, its
//! attributes, comments and processing instructions, so a save loses nothing. The parser accepts no
//! document type declaration, so it never expands an entity or reads another file.

use std::fmt;
use zeroize::Zeroize;

pub const XML_SPACE: &str = "xml:space";
const MAX_DEPTH: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct NodeId(u32);

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Kind {
    Element(String),
    Comment,
    Instruction(String),
}

#[derive(Clone)]
struct Node {
    kind: Kind,
    attributes: Vec<(String, String)>,
    text: Option<String>,
    tail: Option<String>,
    parent: Option<NodeId>,
    children: Vec<NodeId>,
}

/// The tree. Node numbers stay valid in a clone, so a caller can name an entry of the open vault in
/// a candidate copy of it.
#[derive(Clone)]
pub struct Document {
    nodes: Vec<Node>,
    root: NodeId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct XmlError(pub &'static str);

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for XmlError {}

// The text of a vault holds its secrets: clear it before the memory is given back.
impl Drop for Node {
    fn drop(&mut self) {
        self.text.zeroize();
        self.tail.zeroize();
        for (_, value) in &mut self.attributes {
            value.zeroize();
        }
    }
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Document({} nodes)", self.nodes.len())
    }
}

/// True for text that XML 1.0 can hold.
pub fn valid_text(text: &str) -> bool {
    text.chars().all(valid_char)
}

fn valid_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

impl Document {
    pub fn new(root_tag: &str) -> Self {
        let mut document = Document { nodes: Vec::new(), root: NodeId(0) };
        document.root = document.create(root_tag);
        document
    }

    fn push(&mut self, kind: Kind) -> NodeId {
        let id = NodeId(u32::try_from(self.nodes.len()).expect("fewer than 2^32 XML nodes"));
        self.nodes.push(Node {
            kind,
            attributes: Vec::new(),
            text: None,
            tail: None,
            parent: None,
            children: Vec::new(),
        });
        id
    }

    fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.0 as usize]
    }

    fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id.0 as usize]
    }

    pub fn root(&self) -> NodeId {
        self.root
    }

    /// A new element that is not yet in the tree.
    pub fn create(&mut self, tag: &str) -> NodeId {
        self.push(Kind::Element(tag.to_owned()))
    }

    pub fn create_comment(&mut self, text: &str) -> NodeId {
        let id = self.push(Kind::Comment);
        self.node_mut(id).text = Some(text.to_owned());
        id
    }

    pub fn create_instruction(&mut self, target: &str, text: &str) -> NodeId {
        let id = self.push(Kind::Instruction(target.to_owned()));
        self.node_mut(id).text = Some(text.to_owned());
        id
    }

    pub fn kind(&self, id: NodeId) -> &Kind {
        &self.node(id).kind
    }

    /// The tag of an element; an empty string for a comment or a processing instruction.
    pub fn tag(&self, id: NodeId) -> &str {
        match &self.node(id).kind {
            Kind::Element(tag) => tag,
            _ => "",
        }
    }

    pub fn is_element(&self, id: NodeId) -> bool {
        matches!(self.node(id).kind, Kind::Element(_))
    }

    pub fn text(&self, id: NodeId) -> Option<&str> {
        self.node(id).text.as_deref()
    }

    pub fn tail(&self, id: NodeId) -> Option<&str> {
        self.node(id).tail.as_deref()
    }

    pub fn set_text(&mut self, id: NodeId, text: Option<&str>) {
        let node = self.node_mut(id);
        node.text.zeroize();
        node.text = text.map(str::to_owned);
    }

    pub fn set_tail(&mut self, id: NodeId, tail: Option<&str>) {
        let node = self.node_mut(id);
        node.tail.zeroize();
        node.tail = tail.map(str::to_owned);
    }

    pub fn attributes(&self, id: NodeId) -> &[(String, String)] {
        &self.node(id).attributes
    }

    pub fn attribute(&self, id: NodeId, name: &str) -> Option<&str> {
        self.node(id).attributes.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    pub fn set_attribute(&mut self, id: NodeId, name: &str, value: &str) {
        let attributes = &mut self.node_mut(id).attributes;
        match attributes.iter_mut().find(|(key, _)| key == name) {
            Some((_, old)) => {
                old.zeroize();
                *old = value.to_owned();
            }
            None => attributes.push((name.to_owned(), value.to_owned())),
        }
    }

    pub fn remove_attribute(&mut self, id: NodeId, name: &str) {
        self.node_mut(id).attributes.retain(|(key, _)| key != name);
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.node(id).parent
    }

    /// Every child, also comments and processing instructions.
    pub fn children(&self, id: NodeId) -> &[NodeId] {
        &self.node(id).children
    }

    /// Remove a node and its tail from its parent. The node itself stays usable.
    pub fn detach(&mut self, id: NodeId) {
        if let Some(parent) = self.node_mut(id).parent.take() {
            self.node_mut(parent).children.retain(|child| *child != id);
        }
    }

    /// Clear a removed subtree, so that its text does not stay in memory.
    pub fn discard(&mut self, id: NodeId) {
        self.detach(id);
        for node in self.descendants(id) {
            let node = self.node_mut(node);
            node.text.zeroize();
            node.text = None;
            node.tail.zeroize();
            node.tail = None;
            for (_, value) in &mut node.attributes {
                value.zeroize();
            }
            node.attributes.clear();
        }
    }

    /// Move a node to the end of a parent.
    pub fn append(&mut self, parent: NodeId, child: NodeId) {
        let end = self.children(parent).len();
        self.insert(parent, end, child);
    }

    pub fn insert(&mut self, parent: NodeId, index: usize, child: NodeId) {
        let mut ancestor = Some(parent);
        while let Some(node) = ancestor {
            assert_ne!(node, child, "an XML node cannot contain itself");
            ancestor = self.parent(node);
        }
        self.detach(child);
        self.node_mut(child).parent = Some(parent);
        let children = &mut self.node_mut(parent).children;
        let index = index.min(children.len());
        children.insert(index, child);
    }

    /// A new element with optional text at the end of a parent.
    pub fn add(&mut self, parent: NodeId, tag: &str, text: Option<&str>) -> NodeId {
        let child = self.create(tag);
        self.set_text(child, text);
        self.append(parent, child);
        child
    }

    /// The first child element with this tag.
    pub fn child(&self, id: NodeId, tag: &str) -> Option<NodeId> {
        self.children_named(id, tag).next()
    }

    pub fn children_named<'a>(&'a self, id: NodeId, tag: &'a str) -> impl Iterator<Item = NodeId> + 'a {
        self.children(id).iter().copied().filter(move |child| self.tag(*child) == tag)
    }

    /// The first element at a path of tags, `a/b/c`, like `find` in lxml.
    pub fn find(&self, id: NodeId, path: &str) -> Option<NodeId> {
        self.find_all(id, path).into_iter().next()
    }

    pub fn find_all(&self, id: NodeId, path: &str) -> Vec<NodeId> {
        let mut found = vec![id];
        for tag in path.split('/') {
            found = found.into_iter().flat_map(|node| self.children_named(node, tag)).collect();
        }
        found
    }

    /// The text of the first element at a path: `None` without the element, `""` for an empty one.
    pub fn find_text(&self, id: NodeId, path: &str) -> Option<&str> {
        self.find(id, path).map(|node| self.text(node).unwrap_or(""))
    }

    /// This node and every node below it, in document order.
    pub fn descendants(&self, id: NodeId) -> Vec<NodeId> {
        let mut found = Vec::new();
        let mut stack = vec![id];
        while let Some(node) = stack.pop() {
            found.push(node);
            stack.extend(self.children(node).iter().rev());
        }
        found
    }

    pub fn has_ancestor(&self, id: NodeId, tag: &str) -> bool {
        let mut node = self.parent(id);
        while let Some(current) = node {
            if self.tag(current) == tag {
                return true;
            }
            node = self.parent(current);
        }
        false
    }

    /// A copy of a subtree in this document, not yet below a parent. The tail is copied too.
    pub fn copy(&mut self, id: NodeId) -> NodeId {
        let source = self.node(id).clone();
        self.copy_node(source, &mut |document, child| document.copy(child))
    }

    /// A copy of a subtree of another document.
    pub fn copy_from(&mut self, other: &Document, id: NodeId) -> NodeId {
        self.copy_node(other.node(id).clone(), &mut |document, child| document.copy_from(other, child))
    }

    fn copy_node(
        &mut self,
        mut source: Node,
        child_copy: &mut dyn FnMut(&mut Self, NodeId) -> NodeId,
    ) -> NodeId {
        let children = std::mem::take(&mut source.children);
        source.parent = None;
        let id = NodeId(u32::try_from(self.nodes.len()).expect("fewer than 2^32 XML nodes"));
        self.nodes.push(source);
        for child in children {
            let copy = child_copy(self, child);
            self.node_mut(copy).parent = Some(id);
            self.node_mut(id).children.push(copy);
        }
        id
    }

    /// A subtree as a document of its own.
    pub fn extract(&self, id: NodeId) -> Document {
        let mut document = Document { nodes: Vec::new(), root: NodeId(0) };
        document.root = document.copy_from(self, id);
        document
    }

    /// Parse a document and drop the whitespace between elements, as libxml2 does with
    /// `remove_blank_text`. Whitespace that is the whole text of an element stays.
    pub fn parse(data: &[u8]) -> Result<Document, XmlError> {
        let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
        let text = std::str::from_utf8(data).map_err(|_| XmlError("the XML is not UTF-8"))?;
        if !valid_text(text) {
            return Err(XmlError("the XML has a forbidden character"));
        }
        Parser { data: text, at: 0, document: Document::empty(), exact: false, namespaces: false }.run()
    }

    /// Parse a document that is not a vault: all whitespace stays, and names can have a namespace prefix. A
    /// namespace declaration is an attribute like the others; the caller gives the prefixes their meaning.
    /// The text is decoded already, so an encoding in its declaration has no meaning.
    pub fn parse_exact(text: &str) -> Result<Document, XmlError> {
        if !valid_text(text) {
            return Err(XmlError("the XML has a forbidden character"));
        }
        Parser { data: text, at: 0, document: Document::empty(), exact: true, namespaces: true }.run()
    }

    /// Parse a document that may use namespaces. A name keeps its prefix, and a declaration stays an
    /// attribute: the caller decides what they mean. The text has no XML declaration.
    pub fn parse_with_namespaces(text: &str) -> Result<Document, XmlError> {
        if !valid_text(text) {
            return Err(XmlError("the XML has a forbidden character"));
        }
        Parser { data: text, at: 0, document: Document::empty(), exact: false, namespaces: true }.run()
    }

    fn empty() -> Document {
        Document { nodes: Vec::new(), root: NodeId(0) }
    }

    /// The document as ASCII bytes, with character references for all other text.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.nodes.len() * 32);
        self.write(self.root, &mut output, false);
        output
    }

    fn write(&self, id: NodeId, output: &mut Vec<u8>, with_tail: bool) {
        let node = self.node(id);
        match &node.kind {
            Kind::Comment => {
                output.extend_from_slice(b"<!--");
                escape(node.text.as_deref().unwrap_or(""), output, Escape::None);
                output.extend_from_slice(b"-->");
            }
            Kind::Instruction(target) => {
                output.extend_from_slice(b"<?");
                output.extend_from_slice(target.as_bytes());
                if let Some(text) = node.text.as_deref().filter(|text| !text.is_empty()) {
                    output.push(b' ');
                    escape(text, output, Escape::None);
                }
                output.extend_from_slice(b"?>");
            }
            Kind::Element(tag) => {
                output.push(b'<');
                output.extend_from_slice(tag.as_bytes());
                for (name, value) in &node.attributes {
                    output.push(b' ');
                    output.extend_from_slice(name.as_bytes());
                    output.extend_from_slice(b"=\"");
                    escape(value, output, Escape::Attribute);
                    output.push(b'"');
                }
                if node.children.is_empty() && node.text.is_none() {
                    output.extend_from_slice(b"/>");
                } else {
                    output.push(b'>');
                    escape(node.text.as_deref().unwrap_or(""), output, Escape::Text);
                    for child in &node.children {
                        self.write(*child, output, true);
                    }
                    output.extend_from_slice(b"</");
                    output.extend_from_slice(tag.as_bytes());
                    output.push(b'>');
                }
            }
        }
        if with_tail && let Some(tail) = &node.tail {
            escape(tail, output, Escape::Text);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Escape {
    Text,
    Attribute,
    None,
}

fn escape(text: &str, output: &mut Vec<u8>, mode: Escape) {
    for c in text.chars() {
        match c {
            '&' if mode != Escape::None => output.extend_from_slice(b"&amp;"),
            '<' if mode != Escape::None => output.extend_from_slice(b"&lt;"),
            '>' if mode != Escape::None => output.extend_from_slice(b"&gt;"),
            '\r' if mode != Escape::None => output.extend_from_slice(b"&#13;"),
            '"' if mode == Escape::Attribute => output.extend_from_slice(b"&quot;"),
            '\n' if mode == Escape::Attribute => output.extend_from_slice(b"&#10;"),
            '\t' if mode == Escape::Attribute => output.extend_from_slice(b"&#9;"),
            c if c.is_ascii() => output.push(c as u8),
            // A comment or instruction cannot hold a character reference: write it as UTF-8, the
            // encoding of a document that names none.
            c if mode == Escape::None => output.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            c => output.extend_from_slice(format!("&#{};", c as u32).as_bytes()),
        }
    }
}

struct Parser<'a> {
    data: &'a str,
    at: usize,
    document: Document,
    /// Keep all whitespace.
    exact: bool,
    namespaces: bool,
}

struct Open {
    node: NodeId,
    /// `xml:space="preserve"` is in force.
    preserve: bool,
}

impl<'a> Parser<'a> {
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
        let length = rest
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '\u{B7}')))
            .unwrap_or(rest.len());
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
            if open.is_empty() {
                self.skip_blanks();
            } else {
                self.characters(&open)?;
            }
            let rest = self.rest();
            if rest.is_empty() {
                break;
            } else if rest.starts_with("<!--") {
                self.at += 4;
                let text = self.take_until("--", "a comment has no end")?;
                if self.peek() != Some(b'>') {
                    return Err(XmlError("a comment contains two hyphens"));
                }
                self.at += 1;
                if let Some(parent) = open.last() {
                    let node = self.document.create_comment(&newlines(text));
                    self.document.append(parent.node, node);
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
                if let Some(parent) = open.last() {
                    let text = newlines(text.trim_start_matches([' ', '\t', '\r', '\n']));
                    let node = self.document.create_instruction(target, &text);
                    if text.is_empty() {
                        self.document.set_text(node, None);
                    }
                    self.document.append(parent.node, node);
                }
            } else if rest.starts_with("</") {
                self.at += 2;
                let name = self.name()?;
                self.skip_blanks();
                let closed = open.pop().ok_or(XmlError("the XML has an unexpected end tag"))?;
                if self.peek() != Some(b'>') || self.document.tag(closed.node) != name {
                    return Err(XmlError("the XML has a wrong end tag"));
                }
                self.at += 1;
            } else if rest.starts_with('<') && !rest.starts_with("<!") {
                if root.is_some() && open.is_empty() {
                    return Err(XmlError("the XML has two root elements"));
                }
                if open.len() >= MAX_DEPTH {
                    return Err(XmlError("the XML is nested too deeply"));
                }
                self.at += 1;
                let (node, empty) = self.start_tag()?;
                match open.last() {
                    Some(parent) => self.document.append(parent.node, node),
                    None => root = Some(node),
                }
                if !empty {
                    let preserve = match self.document.attribute(node, XML_SPACE) {
                        Some(value) => value == "preserve",
                        None => open.last().is_some_and(|parent| parent.preserve),
                    };
                    let preserve = preserve || self.exact;
                    open.push(Open { node, preserve });
                }
            } else {
                return Err(XmlError("the XML has unsupported markup"));
            }
        }
        if !open.is_empty() {
            return Err(XmlError("the XML ends inside an element"));
        }
        self.document.root = root.ok_or(XmlError("the XML has no element"))?;
        Ok(self.document)
    }

    fn start_tag(&mut self) -> Result<(NodeId, bool), XmlError> {
        let tag = self.name()?;
        let node = self.document.create(tag);
        loop {
            let separated = self.skip_blanks();
            match self.peek() {
                Some(b'>') => {
                    self.at += 1;
                    return Ok((node, false));
                }
                Some(b'/') if self.rest().starts_with("/>") => {
                    self.at += 2;
                    return Ok((node, true));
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
            if raw.contains('<') || self.document.attribute(node, name).is_some() {
                return Err(XmlError("the XML has an invalid attribute"));
            }
            // Literal whitespace in an attribute becomes a space; a character reference stays.
            let value = unescape(&newlines(raw).replace(['\n', '\t'], " "))?;
            self.document.set_attribute(node, name, &value);
        }
    }

    /// Text up to the next markup, with character references and CDATA sections resolved.
    fn characters(&mut self, open: &[Open]) -> Result<(), XmlError> {
        let parent = open.last().expect("an open element");
        let mut value = String::new();
        // Whitespace that was written as such, not as a reference or in a CDATA section.
        let mut only_blanks = true;
        loop {
            let rest = self.rest();
            if let Some(section) = rest.strip_prefix("<![CDATA[") {
                let length = section.find("]]>").ok_or(XmlError("a CDATA section has no end"))?;
                value.push_str(&newlines(&section[..length]));
                self.at += 9 + length + 3;
                only_blanks = false;
                continue;
            }
            let length = rest.find('<').unwrap_or(rest.len());
            if length == 0 {
                break;
            }
            let raw = &rest[..length];
            if raw.contains("]]>") {
                return Err(XmlError("the XML text has a CDATA end"));
            }
            only_blanks &= raw.bytes().all(blank);
            value.push_str(&unescape(&newlines(raw))?);
            self.at += length;
        }
        if value.is_empty() {
            return Ok(());
        }
        let last = self.document.children(parent.node).last().copied();
        if only_blanks && !parent.preserve {
            // Blanks are the text of an element only when it has nothing else. Mixed content keeps
            // its blanks too: they follow an element with text beside it.
            let leaf = last.is_none() && self.rest().starts_with("</");
            let mixed = last.is_some() && self.document.text(parent.node).is_some();
            if !leaf && !mixed {
                value.zeroize();
                return Ok(());
            }
        }
        match last {
            Some(node) => self.document.set_tail(node, Some(&value)),
            None => self.document.set_text(parent.node, Some(&value)),
        }
        value.zeroize();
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

/// XML line ends: CR LF and CR are read as LF.
fn newlines(text: &str) -> String {
    if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n") } else { text.to_owned() }
}

fn unescape(text: &str) -> Result<String, XmlError> {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        output.push_str(&rest[..start]);
        let end = rest[start..].find(';').ok_or(XmlError("the XML has an invalid reference"))? + start;
        let name = &rest[start + 1..end];
        let c = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = match name.strip_prefix("#x") {
                    Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        u32::from_str_radix(hex, 16).ok()
                    }
                    Some(_) => None,
                    None => name
                        .strip_prefix('#')
                        .filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|digits| digits.parse().ok()),
                };
                number
                    .and_then(char::from_u32)
                    .filter(|c| valid_char(*c))
                    .ok_or(XmlError("the XML has an unknown reference"))?
            }
        };
        output.push(c);
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(text: &str) -> String {
        String::from_utf8(Document::parse(text.as_bytes()).unwrap().to_bytes()).unwrap()
    }

    #[test]
    fn blanks_between_elements_go_and_leaf_blanks_stay() {
        assert_eq!(round("<a>\n  <b> </b>\n  <c/>\n</a>"), "<a><b> </b><c/></a>");
        assert_eq!(round("<a>x <b/> </a>"), "<a>x <b/> </a>");
        assert_eq!(round("<a xml:space='preserve'> <b/> </a>"), "<a xml:space=\"preserve\"> <b/> </a>");
        assert_eq!(round("<a><b/>tail<!-- c --></a>"), "<a><b/>tail<!-- c --></a>");
    }

    #[test]
    fn references_and_other_characters_survive() {
        assert_eq!(
            round("<a t='&#10;&quot;'>&lt;&#x1F600;é&#13;</a>"),
            "<a t=\"&#10;&quot;\">&lt;&#128512;&#233;&#13;</a>"
        );
        assert_eq!(round("<a><![CDATA[<x>]]></a>"), "<a>&lt;x&gt;</a>");
    }

    #[test]
    fn an_exact_document_keeps_blanks_and_namespaces() {
        let text = "<?xml version='1.0' encoding='x'?><n:a xmlns:n=\"u\"> <b/> </n:a>";
        let document = Document::parse_exact(text).unwrap();
        assert_eq!(document.tag(document.root()), "n:a");
        assert_eq!(document.to_bytes(), b"<n:a xmlns:n=\"u\"> <b/> </n:a>");
        assert!(Document::parse(text.as_bytes()).is_err());
        for declaration in
            ["", "version=1", "encoding='x'", "version='1.0'encoding='x'", "version='1.0' x='y'"]
        {
            assert!(Document::parse_exact(&format!("<?xml {declaration}?><a/>")).is_err(), "{declaration}");
        }
    }

    #[test]
    fn unsafe_or_broken_documents_are_refused() {
        for text in [
            "<!DOCTYPE a [<!ENTITY e 'x'>]><a>&e;</a>",
            "<a>&e;</a>",
            "<a>&#0;</a>",
            "<a><b></a></b>",
            "<a/><b/>",
            "<a",
            "",
            "<a b='1' b='2'/>",
            "<x:a xmlns:x='y'/>",
            "<a>\u{1}</a>",
            "<a b='<'/>",
        ] {
            assert!(Document::parse(text.as_bytes()).is_err(), "{text}");
        }
        let deep = "<a>".repeat(MAX_DEPTH + 1);
        assert!(Document::parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn namespaces_are_read_only_on_request() {
        let text = "<a xmlns:x='y' x:b='1'><x:c/></a>";
        assert!(Document::parse(text.as_bytes()).is_err());
        let document = Document::parse_with_namespaces(text).unwrap();
        assert_eq!(document.attribute(document.root(), "xmlns:x"), Some("y"));
        assert!(document.child(document.root(), "x:c").is_some());
    }

    #[test]
    fn a_copy_keeps_node_numbers_and_a_moved_node_has_one_parent() {
        let mut document = Document::parse(b"<a><b><c>1</c></b><d/></a>").unwrap();
        let c = document.find(document.root(), "b/c").unwrap();
        let clone = document.clone();
        let d = document.child(document.root(), "d").unwrap();
        document.append(d, c);
        assert_eq!(document.to_bytes(), b"<a><b/><d><c>1</c></d></a>");
        assert_eq!(clone.text(c), Some("1"));
        assert_eq!(clone.to_bytes(), b"<a><b><c>1</c></b><d/></a>");
    }
}

//! A small XML tree with the text and tail model of lxml.
//!
//! A vault holds elements that this program does not know. The tree keeps each of them, its
//! attributes, comments and processing instructions, so a save loses nothing. The parser accepts no
//! document type declaration, so it never expands an entity or reads another file.
//!
//! All nodes of a tree share a few blocks of memory: one for the nodes, one for their lists of children and
//! attributes, and one for all text. A copy of a vault is a copy of these blocks, and one pass clears its text.

mod names;
mod parser;

use names::{Name, Names};
use std::collections::TryReserveError;
use std::fmt;
use std::mem::MaybeUninit;
use std::ops::{Deref, DerefMut, Range};
use zeroize::{Zeroize, zeroize_bytes};

pub const XML_SPACE: &str = "xml:space";

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct NodeId(u32);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind<'a> {
    Element(&'a str),
    Comment,
    Instruction(&'a str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Element(Name),
    Comment,
    Instruction(Name),
}

/// A part of the shared text.
#[derive(Clone, Copy)]
struct Span {
    start: u32,
    length: u32,
}

/// A part of a shared block of list items, with room for more of them.
#[derive(Clone, Copy, Default)]
struct List {
    start: u32,
    length: u32,
    room: u32,
}

#[derive(Clone, Copy)]
struct Attribute {
    name: Name,
    value: Span,
}

#[derive(Clone, Copy)]
struct Node {
    kind: NodeKind,
    parent: Option<NodeId>,
    text: Option<Span>,
    tail: Option<Span>,
    children: List,
    attributes: List,
}

/// The tree. Node numbers stay valid in a clone, so a caller can name an entry of the open vault in
/// a candidate copy of it.
#[derive(Clone)]
pub struct Document {
    nodes: Vec<Node>,
    children: Vec<NodeId>,
    attributes: Vec<Attribute>,
    text: Text,
    names: Names,
    root: NodeId,
    /// Every node is in the tree, and the nodes are in document order. A change of the tree ends this.
    in_order: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct XmlError(pub &'static str);

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for XmlError {}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Document({} nodes)", self.nodes.len())
    }
}

fn index(size: usize) -> u32 {
    u32::try_from(size).expect("a tree of less than 4 GiB")
}

impl Span {
    fn range(self) -> Range<usize> {
        self.start as usize..self.start as usize + self.length as usize
    }
}

impl List {
    fn range(self) -> Range<usize> {
        self.start as usize..self.start as usize + self.length as usize
    }

    /// Insert an item. A list without room moves to the end of the block, with room for as many items again.
    fn insert<T: Copy>(&mut self, block: &mut Vec<T>, at: usize, item: T) {
        if self.length == self.room {
            let old = self.range();
            if old.end == block.len() {
                block.push(item);
                self.room += 1;
            } else {
                self.start = index(block.len());
                self.room = (2 * self.length).max(4);
                block.extend_from_within(old);
                block.resize(self.start as usize + self.room as usize, item);
            }
        }
        let Range { start, end } = self.range();
        block.copy_within(start + at..end, start + at + 1);
        block[start + at] = item;
        self.length += 1;
        index(block.len());
    }

    fn remove<T: Copy>(&mut self, block: &mut [T], at: usize) {
        let Range { start, end } = self.range();
        block.copy_within(start + at + 1..end, start + at);
        self.length -= 1;
    }
}

/// The text of all nodes. It holds the secrets of a vault, so it is cleared before its memory is given back, also when
/// it moves to a larger block.
#[derive(Default)]
struct Text(String);

impl Clone for Text {
    /// A copy has some room, so that its first change does not move all of the text.
    fn clone(&self) -> Self {
        let mut text = String::with_capacity(self.0.len() + self.0.len() / 16);
        text.push_str(&self.0);
        Text(text)
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        self.clear_range(0..self.0.len());
    }
}

impl Text {
    fn reserve(&mut self, more: usize) {
        if self.0.capacity() - self.0.len() < more {
            let mut larger = String::with_capacity((self.0.len() + more).max(2 * self.0.len()).max(64));
            larger.push_str(&self.0);
            self.clear_range(0..self.0.len());
            self.0 = larger;
        }
    }

    /// The parser cuts only blanks from the text, so the room behind it is clean. It can be large, and the system
    /// supplies its memory only at the first use.
    fn clear_range(&mut self, range: Range<usize>) {
        // SAFETY: zeros are valid text, and each range begins and ends between two characters.
        zeroize_bytes(unsafe { self.0[range].as_bytes_mut() });
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn push(&mut self, text: &str) {
        self.reserve(text.len());
        self.0.push_str(text);
    }

    fn push_char(&mut self, c: char) {
        self.push(c.encode_utf8(&mut [0; 4]));
    }

    fn add(&mut self, text: &str) -> Span {
        let start = self.0.len();
        self.push(text);
        self.since(start)
    }

    /// The text from a place to the end.
    fn since(&self, start: usize) -> Span {
        Span { start: index(start), length: index(self.0.len()) - index(start) }
    }

    fn get(&self, span: Span) -> &str {
        &self.0[span.range()]
    }

    fn clear(&mut self, span: Option<Span>) {
        if let Some(span) = span {
            self.clear_range(span.range());
        }
    }

    /// Clear old text and store new text, in the same place when it fits.
    fn replace(&mut self, old: Option<Span>, text: Option<&str>) -> Option<Span> {
        self.clear(old);
        let text = text?;
        match old {
            Some(old) if text.len() <= old.length as usize => {
                let span = Span { start: old.start, length: index(text.len()) };
                // The cleared text has one byte for each character, so every place is a boundary.
                self.0.replace_range(span.range(), text);
                Some(span)
            }
            _ => Some(self.add(text)),
        }
    }
}

/// True for text that XML 1.0 can hold.
pub fn valid_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut long = false;
    for part in bytes.chunks(256) {
        let mut control = false;
        for byte in part {
            control |= (*byte < b' ') & (*byte != b'\t') & (*byte != b'\n') & (*byte != b'\r');
            long |= *byte == 0xEF;
        }
        if control {
            return false;
        }
    }
    // U+FFFE and U+FFFF are the only other characters that XML refuses.
    !long || !bytes.windows(3).any(|part| part[0] == 0xEF && part[1] == 0xBF && part[2] >= 0xBE)
}

impl Document {
    pub fn new(root_tag: &str) -> Self {
        let mut document = Document::empty();
        document.root = document.create(root_tag);
        document
    }

    fn empty() -> Document {
        Document {
            nodes: Vec::new(),
            children: Vec::new(),
            attributes: Vec::new(),
            text: Text::default(),
            names: Names::default(),
            root: NodeId(0),
            in_order: false,
        }
    }

    /// Give back the memory that a finished document does not need, when it is worth a copy.
    fn shrink(&mut self) {
        fn shrink<T>(block: &mut Vec<T>) {
            if block.capacity() - block.len() > block.len() / 8 {
                block.shrink_to_fit();
            }
        }
        shrink(&mut self.nodes);
        shrink(&mut self.children);
        shrink(&mut self.attributes);
        if self.text.0.capacity() - self.text.len() > self.text.len() / 8 {
            self.text = self.text.clone();
        }
    }

    fn push(&mut self, kind: NodeKind) -> NodeId {
        self.in_order = false;
        let id = NodeId(index(self.nodes.len()));
        self.nodes.push(Node {
            kind,
            parent: None,
            text: None,
            tail: None,
            children: List::default(),
            attributes: List::default(),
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
        let name = self.names.add(tag);
        self.push(NodeKind::Element(name))
    }

    pub fn create_comment(&mut self, text: &str) -> NodeId {
        let id = self.push(NodeKind::Comment);
        self.set_text(id, Some(text));
        id
    }

    pub fn create_instruction(&mut self, target: &str, text: &str) -> NodeId {
        let name = self.names.add(target);
        let id = self.push(NodeKind::Instruction(name));
        self.set_text(id, Some(text));
        id
    }

    pub fn kind(&self, id: NodeId) -> Kind<'_> {
        match self.node(id).kind {
            NodeKind::Element(name) => Kind::Element(self.names.get(name)),
            NodeKind::Comment => Kind::Comment,
            NodeKind::Instruction(name) => Kind::Instruction(self.names.get(name)),
        }
    }

    /// The tag of an element; an empty string for a comment or a processing instruction.
    pub fn tag(&self, id: NodeId) -> &str {
        match self.node(id).kind {
            NodeKind::Element(name) => self.names.get(name),
            _ => "",
        }
    }

    pub fn is_element(&self, id: NodeId) -> bool {
        matches!(self.node(id).kind, NodeKind::Element(_))
    }

    pub fn text(&self, id: NodeId) -> Option<&str> {
        self.node(id).text.map(|span| self.text.get(span))
    }

    pub fn tail(&self, id: NodeId) -> Option<&str> {
        self.node(id).tail.map(|span| self.text.get(span))
    }

    pub fn set_text(&mut self, id: NodeId, text: Option<&str>) {
        let node = &mut self.nodes[id.0 as usize];
        node.text = self.text.replace(node.text, text);
    }

    pub fn set_tail(&mut self, id: NodeId, tail: Option<&str>) {
        let node = &mut self.nodes[id.0 as usize];
        node.tail = self.text.replace(node.tail, tail);
    }

    /// The name and the value of each attribute.
    pub fn attributes(&self, id: NodeId) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.attribute_list(id)
            .iter()
            .map(|attribute| (self.names.get(attribute.name), self.text.get(attribute.value)))
    }

    fn attribute_list(&self, id: NodeId) -> &[Attribute] {
        &self.attributes[self.node(id).attributes.range()]
    }

    pub fn has_attributes(&self, id: NodeId) -> bool {
        self.node(id).attributes.length > 0
    }

    pub fn attribute(&self, id: NodeId, name: &str) -> Option<&str> {
        if !self.has_attributes(id) {
            return None;
        }
        self.attributes(id).find(|(key, _)| *key == name).map(|(_, value)| value)
    }

    pub fn set_attribute(&mut self, id: NodeId, name: &str, value: &str) {
        let name = self.names.add(name);
        let list = &mut self.nodes[id.0 as usize].attributes;
        match self.attributes[list.range()].iter_mut().find(|attribute| attribute.name == name) {
            Some(attribute) => {
                attribute.value = self.text.replace(Some(attribute.value), Some(value)).expect("new text");
            }
            None => {
                let value = self.text.add(value);
                list.insert(&mut self.attributes, list.length as usize, Attribute { name, value });
            }
        }
    }

    pub fn remove_attribute(&mut self, id: NodeId, name: &str) {
        let found = self.names.find(name);
        let at = self.attribute_list(id).iter().position(|attribute| Some(attribute.name) == found);
        if let Some(at) = at {
            let list = &mut self.nodes[id.0 as usize].attributes;
            self.text.clear(Some(self.attributes[list.range()][at].value));
            list.remove(&mut self.attributes, at);
        }
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.node(id).parent
    }

    /// Every child, also comments and processing instructions.
    pub fn children(&self, id: NodeId) -> &[NodeId] {
        &self.children[self.node(id).children.range()]
    }

    /// Remove a node and its tail from its parent. The node itself stays usable.
    pub fn detach(&mut self, id: NodeId) {
        self.in_order = false;
        if let Some(parent) = self.node_mut(id).parent.take() {
            let at =
                self.children(parent).iter().position(|child| *child == id).expect("a child of its parent");
            let list = &mut self.nodes[parent.0 as usize].children;
            list.remove(&mut self.children, at);
        }
    }

    /// Clear a removed subtree, so that its text does not stay in memory.
    pub fn discard(&mut self, id: NodeId) {
        self.detach(id);
        for id in self.descendants(id) {
            self.set_text(id, None);
            self.set_tail(id, None);
            for attribute in &self.attributes[self.node(id).attributes.range()] {
                self.text.clear(Some(attribute.value));
            }
            self.node_mut(id).attributes = List::default();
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
        let list = &mut self.nodes[parent.0 as usize].children;
        list.insert(&mut self.children, index.min(list.length as usize), child);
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

    pub fn children_named<'a>(&'a self, id: NodeId, tag: &str) -> impl Iterator<Item = NodeId> + use<'a> {
        let kind = self.names.find(tag).map(NodeKind::Element);
        self.children(id).iter().copied().filter(move |child| Some(self.node(*child).kind) == kind)
    }

    /// The first element at a path of tags, `a/b/c`, like `find` in lxml.
    pub fn find(&self, id: NodeId, path: &str) -> Option<NodeId> {
        match path.split_once('/') {
            Some((tag, rest)) => self.children_named(id, tag).find_map(|node| self.find(node, rest)),
            None => self.child(id, path),
        }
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
        self.walk(id, None).collect()
    }

    /// Every element with this tag that is not in an element with the tag `outer`, in document order.
    pub fn elements_outside(&self, tag: &str, outer: &str) -> Vec<NodeId> {
        let Some(kind) = self.names.find(tag).map(NodeKind::Element) else { return Vec::new() };
        let outer = self.names.find(outer).map(NodeKind::Element);
        if !self.in_order {
            return self.walk(self.root, outer).filter(|node| self.node(*node).kind == kind).collect();
        }
        // One pass over the block of nodes takes less time than a walk through the tree. A subtree is in one piece: it
        // ends at the first node with a parent before it.
        let mut skipped = None;
        let mut found = Vec::new();
        for (node, id) in self.nodes.iter().zip(0..).map(|(node, number)| (node, NodeId(number))) {
            if skipped.is_some() && node.parent >= skipped {
                continue;
            }
            skipped = None;
            if Some(node.kind) == outer && id != self.root {
                skipped = Some(id);
            } else if node.kind == kind {
                found.push(id);
            }
        }
        found
    }

    /// This node and every node below it, in document order, without the subtrees of one kind.
    fn walk(&self, id: NodeId, skipped: Option<NodeKind>) -> impl Iterator<Item = NodeId> {
        let mut first = Some(id);
        let mut open = Vec::new();
        std::iter::from_fn(move || {
            let id = match first.take() {
                Some(id) => id,
                None => loop {
                    let range: &mut Range<usize> = open.last_mut()?;
                    match range.next() {
                        Some(at) if Some(self.node(self.children[at]).kind) == skipped => {}
                        Some(at) => break self.children[at],
                        None => {
                            open.pop();
                        }
                    }
                },
            };
            let list = self.node(id).children;
            if list.length > 0 {
                open.push(list.range());
            }
            Some(id)
        })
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
        // The copy of one node for itself: its text moves when the shared block grows.
        let other = self.extract(id);
        self.copy_from(&other, other.root)
    }

    /// A copy of a subtree of another document.
    pub fn copy_from(&mut self, other: &Document, id: NodeId) -> NodeId {
        let source = other.node(id);
        let mut name = |name| self.names.add(other.names.get(name));
        let kind = match source.kind {
            NodeKind::Element(tag) => NodeKind::Element(name(tag)),
            NodeKind::Comment => NodeKind::Comment,
            NodeKind::Instruction(target) => NodeKind::Instruction(name(target)),
        };
        let copy = self.push(kind);
        let start = self.attributes.len();
        for Attribute { name, value } in other.attribute_list(id) {
            let name = self.names.add(other.names.get(*name));
            let value = self.text.add(other.text.get(*value));
            self.attributes.push(Attribute { name, value });
        }
        let length = index(self.attributes.len() - start);
        let node = Node {
            kind,
            parent: None,
            text: source.text.map(|span| self.text.add(other.text.get(span))),
            tail: source.tail.map(|span| self.text.add(other.text.get(span))),
            children: List::default(),
            attributes: List { start: index(start), length, room: length },
        };
        *self.node_mut(copy) = node;
        // Every child writes the lists of its own subtree. The list of this node comes after them, in one piece.
        let children = other.children(id);
        let copies: Vec<NodeId> = children.iter().map(|child| self.copy_from(other, *child)).collect();
        for child in &copies {
            self.node_mut(*child).parent = Some(copy);
        }
        self.set_children(copy, &copies);
        copy
    }

    fn set_children(&mut self, id: NodeId, children: &[NodeId]) {
        let (start, length) = (index(self.children.len()), index(children.len()));
        self.children.extend_from_slice(children);
        index(self.children.len());
        self.node_mut(id).children = List { start, length, room: length };
    }

    /// A subtree as a document of its own.
    pub fn extract(&self, id: NodeId) -> Document {
        let mut document = Document::empty();
        document.root = document.copy_from(self, id);
        document
    }

    /// The document as ASCII bytes, with character references for all other text.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = Output::default();
        self.write(&mut output, &mut |_, _| None);
        std::mem::take(&mut output.0)
    }

    /// Write the document. `other_text` can give another text for a node; it gets the nodes in document order.
    pub(crate) fn write(&self, output: &mut Output, other_text: OtherText) {
        // About the size of a vault: tags of ten letters.
        output.reserve(self.nodes.len() * 28 + self.text.len() * 5 / 4);
        self.write_node(self.root, output, false, other_text);
    }

    fn write_node(&self, id: NodeId, output: &mut Output, with_tail: bool, other_text: OtherText) {
        let node = self.node(id);
        let text = self.text(id);
        match self.kind(id) {
            Kind::Comment => {
                output.push(b"<!--");
                // A comment or instruction cannot hold a character reference: write it as UTF-8, the
                // encoding of a document that names none.
                output.push(text.unwrap_or("").as_bytes());
                output.push(b"-->");
            }
            Kind::Instruction(target) => {
                output.push(b"<?");
                output.push(target.as_bytes());
                if let Some(text) = text.filter(|text| !text.is_empty()) {
                    output.push(b" ");
                    output.push(text.as_bytes());
                }
                output.push(b"?>");
            }
            Kind::Element(tag) => {
                output.push(b"<");
                output.push(tag.as_bytes());
                for (name, value) in self.attributes(id) {
                    output.push(b" ");
                    output.push(name.as_bytes());
                    output.push(b"=\"");
                    escape(value, output, true);
                    output.push(b"\"");
                }
                if node.children.length == 0 && text.is_none() {
                    output.push(b"/>");
                } else {
                    output.push(b">");
                    match other_text(self, id) {
                        Some(text) => escape(&text, output, false),
                        None => escape(text.unwrap_or(""), output, false),
                    }
                    for child in self.children(id) {
                        self.write_node(*child, output, true, other_text);
                    }
                    output.push(b"</");
                    output.push(tag.as_bytes());
                    output.push(b">");
                }
            }
        }
        if with_tail && let Some(tail) = self.tail(id) {
            escape(tail, output, false);
        }
    }
}

type OtherText<'a> = &'a mut dyn FnMut(&Document, NodeId) -> Option<String>;

/// Bytes with secrets: they are cleared before their memory is given back, also when they move to a larger block.
#[derive(Default)]
pub struct Output(Vec<u8>);

impl Output {
    #[inline]
    pub fn push(&mut self, data: &[u8]) {
        self.reserve(data.len());
        self.0.extend_from_slice(data);
    }

    fn reserve(&mut self, more: usize) {
        self.try_reserve(more).expect("memory for the output");
    }

    pub fn try_reserve(&mut self, more: usize) -> Result<(), TryReserveError> {
        if self.0.capacity() - self.0.len() < more {
            return self.try_reserve_exact(more.max(self.0.len()).max(1024));
        }
        Ok(())
    }

    #[cold]
    pub fn try_reserve_exact(&mut self, more: usize) -> Result<(), TryReserveError> {
        let mut larger = Vec::new();
        larger.try_reserve_exact(self.0.len().saturating_add(more))?;
        larger.extend_from_slice(&self.0);
        self.clear();
        self.0 = larger;
        Ok(())
    }

    /// Clear the bytes. The room behind them is clean.
    fn clear(&mut self) {
        zeroize_bytes(&mut self.0);
    }

    /// Keep only the first bytes, and clear the others.
    pub(crate) fn truncate(&mut self, length: usize) {
        zeroize_bytes(self.0.get_mut(length..).unwrap_or_default());
        self.0.truncate(length);
    }

    /// The memory for the next bytes.
    pub fn room(&mut self) -> &mut [MaybeUninit<u8>] {
        self.0.spare_capacity_mut()
    }

    /// Add the first bytes of the room, and clear `extra` bytes behind them.
    ///
    /// # Safety
    ///
    /// The first bytes have a value.
    pub unsafe fn advance(&mut self, count: usize, extra: usize) {
        let room = self.0.spare_capacity_mut();
        let end = room.len().min(count.saturating_add(extra));
        room[count..end].zeroize();
        // SAFETY: the caller wrote them, and they are inside the room.
        unsafe { self.0.set_len(self.0.len() + count) };
    }
}

impl Deref for Output {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for Output {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The characters that text cannot hold as they are: 1 anywhere, 2 only in an attribute.
const ESCAPED: [u8; 256] = {
    let mut table = [0; 256];
    let mut byte = 128;
    while byte < 256 {
        table[byte] = 1;
        byte += 1;
    }
    (table[b'&' as usize], table[b'<' as usize], table[b'>' as usize], table[b'\r' as usize]) = (1, 1, 1, 1);
    (table[b'"' as usize], table[b'\n' as usize], table[b'\t' as usize]) = (2, 2, 2);
    table
};

fn escape(text: &str, output: &mut Output, attribute: bool) {
    let highest = if attribute { 2 } else { 1 };
    let special = |byte: u8| (1..=highest).contains(&ESCAPED[byte as usize]);
    let mut rest = text;
    while let Some(at) = rest.bytes().position(special) {
        let (plain, next) = rest.split_at(at);
        output.push(plain.as_bytes());
        let mut characters = next.chars();
        match characters.next().expect("a character at this place") {
            '&' => output.push(b"&amp;"),
            '<' => output.push(b"&lt;"),
            '>' => output.push(b"&gt;"),
            '"' => output.push(b"&quot;"),
            c => output.push(format!("&#{};", c as u32).as_bytes()),
        }
        rest = characters.as_str();
    }
    output.push(rest.as_bytes());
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
        let deep = "<a>".repeat(parser::MAX_DEPTH + 1);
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
    fn elements_outside_an_element_are_the_same_before_and_after_a_change() {
        let mut document =
            Document::parse(b"<r><e>1<h><e>2<e/></e></h></e><g><e>3</e><h/></g><e>4</e></r>").unwrap();
        let texts = |document: &Document| -> Vec<String> {
            let found = document.elements_outside("e", "h");
            found.into_iter().map(|node| document.text(node).unwrap_or("").to_owned()).collect()
        };
        assert!(document.in_order);
        assert_eq!(texts(&document), ["1", "3", "4"]);
        let first = document.child(document.root(), "e").unwrap();
        document.append(document.root(), first);
        assert!(!document.in_order);
        assert_eq!(texts(&document), ["3", "4", "1"]);
        assert!(document.elements_outside("none", "h").is_empty());
        assert_eq!(document.elements_outside("e", "none").len(), 5);
        // A node that is not in the tree yet.
        let mut document = Document::parse(b"<e><e/><h><e/></h></e>").unwrap();
        for outer in ["h", "e"] {
            let before = document.elements_outside("e", outer);
            let mut changed = document.clone();
            changed.create("e");
            assert_eq!(changed.elements_outside("e", outer), before);
        }
        document.create("e");
        assert_eq!(document.elements_outside("e", "h").len(), 2);
    }

    #[test]
    fn old_text_is_cleared_in_place() {
        let mut document =
            Document::parse(b"<a><b x='old 1'>old 2</b>old 3<c>old 4<d y='old 5'>old 6</d></c></a>").unwrap();
        let (b, c) = {
            let child = |tag| document.child(document.root(), tag).unwrap();
            (child("b"), child("c"))
        };
        document.set_text(b, Some("a longer text than before"));
        document.set_tail(b, Some("t"));
        document.set_attribute(b, "x", "old 7, which is longer");
        document.set_attribute(b, "x", "short");
        document.set_attribute(b, "z", "old 8");
        document.remove_attribute(b, "z");
        document.discard(c);
        assert!(!document.text.0.contains("old"));
        assert_eq!(document.to_bytes(), b"<a><b x=\"short\">a longer text than before</b>t</a>");
    }

    #[test]
    fn lists_that_grow_by_turns_keep_their_own_items() {
        let mut document = Document::new("r");
        let root = document.root();
        let parents: Vec<_> = (0..5).map(|_| document.add(root, "p", None)).collect();
        for number in 0..12 {
            for parent in &parents {
                document.add(*parent, "c", Some(&format!("{number} of {}", parent.0)));
                document.set_attribute(*parent, &format!("a{number}"), &format!("{number} of {}", parent.0));
            }
        }
        let copies: Vec<_> = parents.iter().map(|parent| document.copy(*parent)).collect();
        for (copy, parent) in copies.iter().zip(&parents) {
            let expected: Vec<_> = (0..12).map(|number| format!("{number} of {}", parent.0)).collect();
            for node in [*copy, *parent] {
                let texts: Vec<_> =
                    document.children(node).iter().map(|child| document.text(*child).unwrap()).collect();
                assert_eq!(texts, expected);
                assert!(document.attributes(node).map(|(_, value)| value).eq(expected.iter()));
            }
            // A list that is full, between others, gets one more item.
            document.set_attribute(*copy, "last", "1");
        }
        assert!(parents.iter().all(|parent| document.attributes(*parent).len() == 12));
        assert!(copies.iter().all(|copy| document.attributes(*copy).len() == 13));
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

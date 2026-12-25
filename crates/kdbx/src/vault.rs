//! An open vault: its groups, entries, fields, history and attachments.

use crate::codec::{self, Cipher, Content, DerivedKey, EncryptionPolicy, Error, Header, Inner, Kdf};
use crate::xml::{Document, NodeId};
use crate::{decode64_lenient, encode64, time};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The fields that are not custom properties.
pub const RESERVED: [&str; 10] =
    ["Title", "UserName", "Password", "URL", "Tags", "IconID", "Times", "History", "Notes", "otp"];

pub struct Vault {
    content: Content,
    password: Option<Zeroizing<String>>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
}

impl Clone for Vault {
    fn clone(&self) -> Self {
        Vault {
            content: Content {
                header: self.content.header.clone(),
                inner: self.content.inner.clone(),
                document: self.content.document.clone(),
                key: self.content.key.clone(),
            },
            password: self.password.clone(),
            keyfile: self.keyfile.clone(),
        }
    }
}

// Never show content or keys in a panic message or log.
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vault(KDBX {}.{})", self.version().0, self.version().1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Entry(pub NodeId);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Group(pub NodeId);

/// The fields of an entry to create. An empty URL, note or code setup is left out.
#[derive(Default, Clone, Copy)]
pub struct NewEntry<'a> {
    pub title: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub url: Option<&'a str>,
    pub notes: Option<&'a str>,
    pub otp: Option<&'a str>,
}

impl Vault {
    pub fn open(encrypted: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> Result<Vault, Error> {
        Vault::open_known(encrypted, password, keyfile, &[], None)
    }

    /// Open with a [`Vault::derived_key`] from an earlier time. The key derivation runs only when the file, the password
    /// or the key file are not those of that key.
    pub fn open_derived(
        encrypted: &[u8],
        password: Option<&str>,
        keyfile: Option<&[u8]>,
        derived: &[u8],
    ) -> Result<Vault, Error> {
        Vault::open_known(encrypted, password, keyfile, &[], Some(derived))
    }

    /// The result of the key derivation, for [`Vault::open_derived`]. It opens the file like the password, and gives a
    /// fast test for guesses of the password: keep it only where the password itself could be.
    pub fn derived_key(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.content.key.as_ref().map(DerivedKey::to_bytes)
    }

    /// Open with the password and the key file of this open vault. The key derivation does not run for a file with the
    /// key derivation seed of this vault, or of one of the `others`.
    pub fn open_related(&self, encrypted: &[u8], others: &[&Vault]) -> Result<Vault, Error> {
        let known: Vec<_> =
            [&[self], others].concat().iter().filter_map(|vault| vault.content.key.as_ref()).collect();
        Vault::open_known(encrypted, self.password(), self.keyfile(), &known, None)
    }

    fn open_known(
        encrypted: &[u8],
        password: Option<&str>,
        keyfile: Option<&[u8]>,
        known: &[&DerivedKey],
        derived: Option<&[u8]>,
    ) -> Result<Vault, Error> {
        Ok(Vault {
            content: codec::open(encrypted, password, keyfile, known, derived)?,
            password: password.map(|value| Zeroizing::new(value.to_owned())),
            keyfile: keyfile.map(|value| Zeroizing::new(value.to_vec())),
        })
    }

    /// An empty vault with one root group.
    pub fn create(
        password: Option<&str>,
        keyfile: Option<&[u8]>,
        cipher: Cipher,
        kdf: Kdf,
        major: u16,
    ) -> Result<Vault, Error> {
        let mut document = Document::new("KeePassFile");
        let root = document.root();
        let meta = document.add(root, "Meta", None);
        document.add(meta, "Generator", Some("akdbx"));
        document.add(meta, "DatabaseName", None);
        document.add(meta, "RecycleBinEnabled", Some("True"));
        document.add(meta, "RecycleBinUUID", Some(&encode64(&[0; 16])));
        if major < 4 {
            document.add(meta, "Binaries", None);
        }
        document.add(root, "Root", None);
        let header = Header::new(major, cipher, kdf)?;
        let mut vault = Vault {
            content: Content { header, inner: Inner::new()?, document, key: None },
            password: password.map(|value| Zeroizing::new(value.to_owned())),
            keyfile: keyfile.map(|value| Zeroizing::new(value.to_vec())),
        };
        let group = vault.new_group("Root");
        let place = vault.doc().child(root, "Root").expect("created above");
        vault.doc_mut().append(place, group.0);
        Ok(vault)
    }

    /// Encrypt with a fresh master seed, IV and stream key. The seed of the key derivation stays.
    pub fn save(&mut self) -> Result<Vec<u8>, Error> {
        let password = self.password.as_ref().map(|value| value.as_str());
        let keyfile = self.keyfile.as_ref().map(|value| value.as_slice());
        codec::save(&mut self.content, password, keyfile)
    }

    /// [`Vault::save`], and the vault that these bytes give when they are opened again. The key must also open
    /// `current`, the file that this vault comes from. This finds a fault in the memory of the key before a file has it.
    pub fn save_and_open(&mut self, current: &[u8]) -> Result<(Vec<u8>, Vault), Error> {
        let (encrypted, content) = codec::save_and_open(&mut self.content, current)?;
        let opened = Vault { content, password: self.password.clone(), keyfile: self.keyfile.clone() };
        Ok((encrypted, opened))
    }

    /// The major and minor format version.
    pub fn version(&self) -> (u16, u16) {
        (self.content.header.major, self.content.header.minor)
    }

    pub fn set_minor_version(&mut self, minor: u16) {
        self.content.header.minor = minor;
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_ref().map(|value| value.as_str())
    }

    pub fn keyfile(&self) -> Option<&[u8]> {
        self.keyfile.as_ref().map(|value| value.as_slice())
    }

    pub fn cipher(&self) -> Result<Cipher, Error> {
        self.content.header.cipher()
    }

    pub fn kdf(&self) -> Result<Kdf, Error> {
        Ok(self.content.header.kdf()?.0)
    }

    /// The hardware key challenge of this vault, or `None` when it cannot use such a key.
    pub fn challenge(&self) -> Option<Vec<u8>> {
        codec::challenge(&self.content.header)
    }

    /// The protection of a KDBX 4 vault, for a comparison with another one.
    pub fn encryption_policy(&self) -> Result<EncryptionPolicy, Error> {
        codec::policy(&self.content)
    }

    /// The hash of the outer header, which the XML of a KDBX 3 vault repeats.
    pub fn header_hash(&self) -> [u8; 32] {
        Sha256::digest(self.content.header.build()).into()
    }

    pub fn doc(&self) -> &Document {
        &self.content.document
    }

    pub fn doc_mut(&mut self) -> &mut Document {
        &mut self.content.document
    }

    /// The child of `Meta` with this tag.
    pub fn meta(&self, tag: &str) -> Option<NodeId> {
        self.doc().find(self.doc().root(), &format!("Meta/{tag}"))
    }

    pub fn encode_time(&self, value: DateTime<Utc>) -> String {
        time::encode(value, self.version().0)
    }

    pub fn decode_time(&self, text: &str) -> Option<DateTime<Utc>> {
        time::decode(text, self.version().0)
    }

    pub fn root_group(&self) -> Option<Group> {
        self.doc().find(self.doc().root(), "Root/Group").map(Group)
    }

    /// The elements with a tag that are not in a history: a vault has many more old versions than entries.
    fn all(&self, tag: &str) -> Vec<NodeId> {
        self.doc().elements_outside(tag, "History")
    }

    /// Every group, the root group first.
    pub fn groups(&self) -> Vec<Group> {
        self.all("Group").into_iter().map(Group).collect()
    }

    /// Every entry, without the versions in the history.
    pub fn entries(&self) -> Vec<Entry> {
        self.all("Entry").into_iter().map(Entry).collect()
    }

    pub fn find_entry(&self, uuid: Uuid) -> Option<Entry> {
        self.find_uuid("Entry", uuid).map(Entry)
    }

    pub fn find_group(&self, uuid: Uuid) -> Option<Group> {
        self.find_uuid("Group", uuid).map(Group)
    }

    fn find_uuid(&self, tag: &str, uuid: Uuid) -> Option<NodeId> {
        let doc = self.doc();
        let wanted = encode64(uuid.as_bytes());
        self.all(tag).into_iter().find(|node| {
            let Some(text) = doc.child(*node, "UUID").and_then(|node| doc.text(node)) else { return false };
            // Most of the identifiers differ in the letters of the first 15 bytes, and need no decoding.
            let other = text.len() == wanted.len() && text.as_bytes()[..20] != wanted.as_bytes()[..20];
            !other && Entry(*node).uuid(self) == Some(uuid)
        })
    }

    pub fn recycle_bin(&self) -> Option<Group> {
        let text = self.doc().text(self.meta("RecycleBinUUID")?)?;
        self.find_group(Uuid::from_slice(&decode64_lenient(text)?).ok()?)
    }

    pub fn recycle_bin_or_create(&mut self) -> Option<Group> {
        if let Some(group) = self.recycle_bin() {
            return Some(group);
        }
        let (field, root) = (self.meta("RecycleBinUUID")?, self.root_group()?);
        let group = self.add_group(root, "Recycle Bin");
        let uuid = encode64(group.uuid(self)?.as_bytes());
        self.doc_mut().set_text(field, Some(&uuid));
        Some(group)
    }

    fn new_element(&mut self, tag: &str) -> NodeId {
        let now = self.encode_time(Utc::now());
        let uuid = encode64(Uuid::new_v4().as_bytes());
        let doc = self.doc_mut();
        let node = doc.create(tag);
        doc.add(node, "UUID", Some(&uuid));
        let times = doc.add(node, "Times", None);
        for (field, value) in [
            ("CreationTime", now.as_str()),
            ("LastModificationTime", &now),
            ("LastAccessTime", &now),
            ("ExpiryTime", &now),
            ("Expires", "False"),
            ("UsageCount", "0"),
            ("LocationChanged", &now),
        ] {
            doc.add(times, field, Some(value));
        }
        node
    }

    fn new_group(&mut self, name: &str) -> Group {
        let node = self.new_element("Group");
        self.doc_mut().add(node, "Name", Some(name));
        Group(node)
    }

    pub fn add_group(&mut self, parent: Group, name: &str) -> Group {
        let group = self.new_group(name);
        self.doc_mut().append(parent.0, group.0);
        group
    }

    /// A new entry at the end of a group. It does not look for one with the same title.
    pub fn add_entry(&mut self, parent: Group, fields: NewEntry<'_>) -> Entry {
        let entry = Entry(self.new_element("Entry"));
        entry.set_field(self, "Title", fields.title, None);
        entry.set_field(self, "UserName", fields.username, None);
        entry.set_field(self, "Password", fields.password, Some(true));
        for (key, value, protect) in
            [("URL", fields.url, None), ("Notes", fields.notes, None), ("otp", fields.otp, Some(true))]
        {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                entry.set_field(self, key, value, protect);
            }
        }
        let doc = self.doc_mut();
        let auto = doc.add(entry.0, "AutoType", None);
        doc.add(auto, "Enabled", Some("True"));
        doc.add(auto, "DataTransferObfuscation", Some("0"));
        doc.add(auto, "DefaultSequence", Some(""));
        let association = doc.add(auto, "Association", None);
        doc.add(association, "Window", Some(""));
        doc.add(association, "KeystrokeSequence", Some(""));
        doc.append(parent.0, entry.0);
        entry
    }

    /// The attachments of a KDBX 4 vault, by number, without their flag byte.
    pub fn inner_binaries(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.content.inner.binaries.iter().map(|data| &data[1..])
    }

    /// True for an attachment of a KDBX 4 vault that a program keeps protected in its memory.
    pub fn is_protected_binary(&self, number: usize) -> bool {
        self.content
            .inner
            .binaries
            .get(number)
            .and_then(|data| data.first())
            .is_some_and(|flag| flag & 1 == 1)
    }

    /// Add a protected attachment to a KDBX 4 vault and return its number.
    pub fn push_inner_binary(&mut self, data: &[u8]) -> usize {
        self.push_inner_binary_with(data, true)
    }

    /// Add an attachment to a KDBX 4 vault, with or without the flag that asks to protect it in memory.
    pub fn push_inner_binary_with(&mut self, data: &[u8], protected: bool) -> usize {
        self.content.inner.binaries.push([&[u8::from(protected)], data].concat());
        self.content.inner.binaries.len() - 1
    }

    /// Resolve the field references of other KeePass programs, `{REF:P@I:...}`. `None` when a
    /// reference has no target, asks for an identifier, or never ends.
    pub fn resolve(&self, value: &str) -> Option<Zeroizing<String>> {
        let mut value = Zeroizing::new(value.to_owned());
        for _ in 0..32 {
            let Some((reference, wanted, search, target)) = find_reference(&value) else {
                return Some(value);
            };
            let entry = if search == 'I' {
                self.find_entry(Uuid::parse_str(target).ok()?)
            } else {
                let key = field_name(search)?;
                self.entries().into_iter().find(|entry| entry.field(self, key) == Some(target))
            }?;
            let found = entry.field(self, field_name(wanted)?)?;
            let next = Zeroizing::new(value.replace(reference, found));
            // The limit also stops references that make the value grow.
            if next.len() > 1 << 20 {
                return None;
            }
            value = next;
        }
        None
    }
}

fn field_name(letter: char) -> Option<&'static str> {
    Some(match letter {
        'T' => "Title",
        'U' => "UserName",
        'P' => "Password",
        'A' => "URL",
        'N' => "Notes",
        _ => return None,
    })
}

fn find_reference(value: &str) -> Option<(&str, char, char, &str)> {
    let known = |b: u8| b"TUPANI".contains(&b);
    for (start, _) in value.match_indices("{REF:") {
        let rest = &value[start + 5..];
        let head = rest.as_bytes();
        if head.len() < 6 || !known(head[0]) || head[1] != b'@' || !known(head[2]) || head[3] != b':' {
            continue;
        }
        match rest[4..].find('}') {
            Some(length) if length > 0 => {
                let reference = &value[start..start + 5 + 4 + length + 1];
                return Some((reference, head[0] as char, head[2] as char, &rest[4..4 + length]));
            }
            _ => {}
        }
    }
    None
}

macro_rules! element {
    ($name:ident) => {
        impl $name {
            pub fn uuid(self, vault: &Vault) -> Option<Uuid> {
                let node = vault.doc().child(self.0, "UUID")?;
                Uuid::from_slice(&decode64_lenient(vault.doc().text(node)?)?).ok()
            }

            pub fn set_uuid(self, vault: &mut Vault, uuid: Uuid) {
                self.set_child(vault, "UUID", &encode64(uuid.as_bytes()));
            }

            /// The text of a child element; `None` when it is missing or empty.
            pub fn child_text<'v>(self, vault: &'v Vault, tag: &str) -> Option<&'v str> {
                vault.doc().child(self.0, tag).and_then(|node| vault.doc().text(node))
            }

            /// Replace a child element; the new one goes to the end, as in other KeePass programs.
            pub fn set_child(self, vault: &mut Vault, tag: &str, value: &str) {
                let doc = vault.doc_mut();
                if let Some(node) = doc.child(self.0, tag) {
                    doc.discard(node);
                }
                doc.add(self.0, tag, Some(value));
            }

            pub fn time(self, vault: &Vault, field: &str) -> Option<DateTime<Utc>> {
                let times = vault.doc().child(self.0, "Times")?;
                let node = vault.doc().child(times, field)?;
                vault.decode_time(vault.doc().text(node)?)
            }

            /// Set a time that the record already has.
            pub fn set_time(self, vault: &mut Vault, field: &str, value: DateTime<Utc>) {
                let text = vault.encode_time(value);
                let doc = vault.doc_mut();
                if let Some(node) = doc.child(self.0, "Times").and_then(|times| doc.child(times, field)) {
                    doc.set_text(node, Some(&text));
                }
            }

            /// Record an access, and with `modify` also a change.
            pub fn touch(self, vault: &mut Vault, modify: bool) {
                let now = Utc::now();
                self.set_time(vault, "LastAccessTime", now);
                if modify {
                    self.set_time(vault, "LastModificationTime", now);
                }
            }

            /// The nearest group around this element.
            pub fn parent(self, vault: &Vault) -> Option<Group> {
                let mut node = vault.doc().parent(self.0);
                while let Some(current) = node {
                    if vault.doc().tag(current) == "Group" {
                        return Some(Group(current));
                    }
                    node = vault.doc().parent(current);
                }
                None
            }

            pub fn move_to(self, vault: &mut Vault, group: Group) {
                vault.doc_mut().append(group.0, self.0);
            }

            /// Remove the element and clear its text.
            pub fn delete(self, vault: &mut Vault) {
                vault.doc_mut().discard(self.0);
            }
        }
    };
}

element!(Entry);
element!(Group);

impl Group {
    pub fn name(self, vault: &Vault) -> Option<&str> {
        self.child_text(vault, "Name")
    }

    pub fn is_root(self, vault: &Vault) -> bool {
        vault.doc().parent(self.0).is_some_and(|parent| vault.doc().tag(parent) == "Root")
    }

    pub fn entries(self, vault: &Vault) -> Vec<Entry> {
        vault.doc().children_named(self.0, "Entry").map(Entry).collect()
    }

    pub fn subgroups(self, vault: &Vault) -> Vec<Group> {
        vault.doc().children_named(self.0, "Group").map(Group).collect()
    }

    /// The names from below the root group down to this group. The group's own name can be missing.
    pub fn path(self, vault: &Vault) -> Vec<Option<String>> {
        if self.is_root(vault) || self.parent(vault).is_none() {
            return Vec::new();
        }
        let mut path = parents(self.parent(vault), vault);
        path.push(self.name(vault).map(str::to_owned));
        path
    }
}

fn parents(mut group: Option<Group>, vault: &Vault) -> Vec<Option<String>> {
    let mut path = Vec::new();
    while let Some(current) = group.filter(|group| !group.is_root(vault)) {
        if let Some(name) = current.name(vault) {
            path.insert(0, Some(name.to_owned()));
        }
        group = current.parent(vault);
    }
    path
}

impl Entry {
    fn string(self, vault: &Vault, key: &str) -> Option<NodeId> {
        let doc = vault.doc();
        doc.children_named(self.0, "String")
            .find(|node| doc.child(*node, "Key").and_then(|key| doc.text(key)) == Some(key))
    }

    fn value(self, vault: &Vault, key: &str) -> Option<NodeId> {
        vault.doc().child(self.string(vault, key)?, "Value")
    }

    /// A field of the entry; `None` when it is missing or empty after a load.
    pub fn field<'v>(self, vault: &'v Vault, key: &str) -> Option<&'v str> {
        vault.doc().text(self.value(vault, key)?)
    }

    /// Whether the entry has the field, also when it is empty.
    pub fn has_field(self, vault: &Vault, key: &str) -> bool {
        self.string(vault, key).is_some()
    }

    pub fn is_protected(self, vault: &Vault, key: &str) -> bool {
        self.value(vault, key).and_then(|node| vault.doc().attribute(node, "Protected")) == Some("True")
    }

    /// Write a field at the end of the entry. `None` for `protected` keeps the present flag.
    pub fn set_field(self, vault: &mut Vault, key: &str, value: &str, protected: Option<bool>) {
        let flag = match protected {
            Some(flag) => Some(if flag { "True" } else { "False" }.to_owned()),
            None => self
                .value(vault, key)
                .and_then(|node| vault.doc().attribute(node, "Protected"))
                .map(str::to_owned),
        };
        self.remove_field(vault, key);
        let doc = vault.doc_mut();
        let node = doc.add(self.0, "String", None);
        doc.add(node, "Key", Some(key));
        let node = doc.add(node, "Value", Some(value));
        if let Some(flag) = flag {
            doc.set_attribute(node, "Protected", &flag);
        }
    }

    /// Remove a field; false when the entry does not have it.
    pub fn remove_field(self, vault: &mut Vault, key: &str) -> bool {
        let node = self.string(vault, key);
        if let Some(node) = node {
            vault.doc_mut().discard(node);
        }
        node.is_some()
    }

    /// The names of all fields, in the order of the record.
    pub fn field_names(self, vault: &Vault) -> Vec<&str> {
        let doc = vault.doc();
        doc.children_named(self.0, "String").filter_map(|node| doc.text(doc.child(node, "Key")?)).collect()
    }

    pub fn custom_names(self, vault: &Vault) -> Vec<&str> {
        self.field_names(vault).into_iter().filter(|name| !RESERVED.contains(name)).collect()
    }

    pub fn title(self, vault: &Vault) -> Option<&str> {
        self.field(vault, "Title")
    }

    pub fn username(self, vault: &Vault) -> Option<&str> {
        self.field(vault, "UserName")
    }

    pub fn password(self, vault: &Vault) -> Option<&str> {
        self.field(vault, "Password")
    }

    pub fn url(self, vault: &Vault) -> Option<&str> {
        self.field(vault, "URL")
    }

    pub fn notes(self, vault: &Vault) -> Option<&str> {
        self.field(vault, "Notes")
    }

    /// Set the password; a field that was missing or empty becomes a protected one.
    pub fn set_password(self, vault: &mut Vault, value: &str) {
        let protect = self.password(vault).is_none_or(str::is_empty).then_some(true);
        self.set_field(vault, "Password", value, protect);
    }

    pub fn tags(self, vault: &Vault) -> Vec<String> {
        match self.child_text(vault, "Tags") {
            Some(text) if !text.is_empty() => text.split([',', ';']).map(str::to_owned).collect(),
            _ => Vec::new(),
        }
    }

    pub fn history(self, vault: &Vault) -> Vec<Entry> {
        let doc = vault.doc();
        doc.child(self.0, "History")
            .map(|history| doc.children_named(history, "Entry").map(Entry).collect())
            .unwrap_or_default()
    }

    /// Put a copy of the present record at the end of its history.
    pub fn save_history(self, vault: &mut Vault) {
        let doc = vault.doc_mut();
        let copy = doc.copy(self.0);
        doc.set_tail(copy, None);
        if let Some(old) = doc.child(copy, "History") {
            doc.discard(old);
        }
        let history = match doc.child(self.0, "History") {
            Some(node) => node,
            None => doc.add(self.0, "History", None),
        };
        doc.append(history, copy);
    }

    /// Each attachment: its name and the number of its data.
    pub fn attachments(self, vault: &Vault) -> Vec<(Option<&str>, Option<usize>)> {
        let doc = vault.doc();
        doc.children_named(self.0, "Binary")
            .map(|node| {
                let name = doc.child(node, "Key").and_then(|key| doc.text(key));
                let number = doc.child(node, "Value").and_then(|value| doc.attribute(value, "Ref"));
                (name, number.and_then(|number| number.parse().ok()))
            })
            .collect()
    }

    pub fn add_attachment(self, vault: &mut Vault, number: usize, name: &str) {
        let doc = vault.doc_mut();
        let node = doc.add(self.0, "Binary", None);
        doc.add(node, "Key", Some(name));
        let value = doc.add(node, "Value", None);
        doc.set_attribute(value, "Ref", &number.to_string());
    }

    /// The group names and the title.
    pub fn path(self, vault: &Vault) -> Vec<Option<String>> {
        let mut path = parents(self.parent(vault), vault);
        path.push(self.title(vault).map(str::to_owned));
        path
    }

    pub fn expires(self, vault: &Vault) -> bool {
        vault.doc().find_text(self.0, "Times/Expires") == Some("True")
    }
}
